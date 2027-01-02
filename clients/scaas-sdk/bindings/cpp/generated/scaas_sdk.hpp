#pragma once

#include <algorithm>
#include <bit>
#include <chrono>
#include <cstdint>
#include <exception>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <streambuf>
#include <type_traits>
#include <variant>
#include <vector>

#include "scaas_sdk_scaffolding.hpp"

#ifndef UNIFFI_CPP_RUST_STREAM
#define UNIFFI_CPP_RUST_STREAM
namespace uniffi {
struct RustStreamBuffer: std::basic_streambuf<char> {
    RustStreamBuffer(RustBuffer *buf) {
        char* data = reinterpret_cast<char*>(buf->data);
        this->setg(data, data, data + buf->len);
        this->setp(data, data + buf->capacity);
    }
    ~RustStreamBuffer() = default;

private:
    RustStreamBuffer() = delete;
    RustStreamBuffer(const RustStreamBuffer &) = delete;
    RustStreamBuffer(RustStreamBuffer &&) = delete;

    RustStreamBuffer &operator=(const RustStreamBuffer &) = delete;
    RustStreamBuffer &operator=(RustStreamBuffer &&) = delete;
};

struct RustStream: std::basic_iostream<char> {
    RustStream(RustBuffer *buf):
        std::basic_iostream<char>(&streambuf), streambuf(RustStreamBuffer(buf)) { }

    template <typename T, typename = std::enable_if_t<std::is_arithmetic_v<T>>>
    RustStream &operator>>(T &val) {
        read(reinterpret_cast<char *>(&val), sizeof(T));

        if (std::endian::native != std::endian::big) {
            auto bytes = reinterpret_cast<char *>(&val);

            std::reverse(bytes, bytes + sizeof(T));
        }

        return *this;
    }

    template <typename T, typename = std::enable_if_t<std::is_arithmetic_v<T>>>
    RustStream &operator<<(T val) {
        if (std::endian::native != std::endian::big) {
            auto bytes = reinterpret_cast<char *>(&val);

            std::reverse(bytes, bytes + sizeof(T));
        }

        write(reinterpret_cast<char *>(&val), sizeof(T));

        return *this;
    }
private:
    RustStreamBuffer streambuf;
};

}
#endif

namespace scaas_sdk {
struct Account;
struct Admin;
struct AnonReceive;
struct CancelToken;
struct Confidential;
struct Dex;
struct ImportReview;
struct Op;
struct PqzAnonLinkReview;
struct PqzAnonTaxReview;
struct PqzAnonViewKey;
struct Prepared;
struct PreparedOrder;
struct ProfileKeychain;
struct RegistryWrite;
struct Sdk;
struct SecretBytes;
struct SeedBackup;
struct Subscription;
struct SyncAuthenticator;
struct SyncStore;
struct UnsignedRegistration;
struct UserProfile;
struct UserProfiles;
struct Vault;
struct Wallet;
struct ZetherAnonViewKey;
struct AcceptMembership;
struct AcceptPqzTokenKeyExposure;
struct AccountInfo;
struct AddNative;
struct AddReserve;
struct AddUa;
struct AddWatch;
struct AnonDedication;
struct AnonOwed;
struct AnonPayeeTerms;
struct AnonPaymentNotice;
struct AnonReceiveRequest;
struct AnonReceived;
struct Assertion;
struct AssertionRequest;
struct AttrsArgs;
struct AuditorConsent;
struct AuditorListConsent;
struct Balances;
struct BindingConfig;
struct BlsMultiPart;
struct Burn;
struct CancelAll;
struct CancelNonce;
struct CancelOrder;
struct CancelWrapOrder;
struct Caps;
struct CarriedInvoice;
struct ChainProfile;
struct ChainSettings;
struct CheckedInvoice;
struct ConfirmDeleteProfile;
struct ConfirmExportProfile;
struct ConfirmImportedResign;
struct ConfirmMigratedSeeds;
struct ConfirmPayerLink;
struct ConfirmRemove;
struct ConfirmRemoveUnbacked;
struct Create3Preview;
struct CreatePasskeyKey;
struct CreatePublicWraps;
struct CreateSeKey;
struct CredentialRef;
struct Cursor;
struct DelegateRevoke;
struct DeletePreview;
struct DeriveChild;
struct DeriveFromKey;
struct DeriveFromSignature;
struct Endpoint;
struct EndpointConfig;
struct Envelope;
struct Execute;
struct FreezeRecord;
struct GasBase;
struct GasLine;
struct GasPerByte;
struct GasPerItem;
struct GasRows;
struct GasSources;
struct GasTable;
struct GasVerify;
struct Generate;
struct HiddenFeeFit;
struct HiddenMatch;
struct HistoryItem;
struct HistoryPage;
struct ImportChoices;
struct ImportExpect;
struct ImportKey;
struct ImportWords;
struct ImportedKey;
struct InvoiceCarried;
struct InvoiceChoice;
struct InvoiceOffer;
struct InvoicePayment;
struct InvoiceReference;
struct InvoiceSigned;
struct InvoiceToken;
struct IssuedInvoice;
struct KdfParams;
struct KemArgs;
struct KemRecord;
struct KeyPolicy;
struct LegRecord;
struct Limits;
struct LiquidityOrder;
struct LiquidityToken;
struct ListedDex;
struct ListedToken;
struct MemoryProtection;
struct MigratedSeeds;
struct MsigLeafValue;
struct MsigMemberArgs;
struct MsigRegister;
struct MsigSlotState;
struct MsigState;
struct MsigStructureArgs;
struct MsigUpdatePlan;
struct NativeAddress;
struct NativeCap;
struct NativeKeyRef;
struct NativeQuote;
struct NativeSend;
struct NewSeed;
struct OpItem;
struct OrderRecord;
struct OrderTerms;
struct OwnerRelay;
struct PasskeyCreated;
struct PauseRecord;
struct Pay;
struct PayMeta;
struct PayUnderMandate;
struct PayWithTax;
struct PayeeFee;
struct PayeesOverCap;
struct PayerAuth;
struct Payment;
struct PaymentKemAttrs;
struct PositionReader;
struct PqzAccountOp;
struct PqzAnonAskedSigner;
struct PqzAnonAspLists;
struct PqzAnonAttempt;
struct PqzAnonAudit;
struct PqzAnonAuditDeposit;
struct PqzAnonAuditRequest;
struct PqzAnonAuditSpend;
struct PqzAnonAvailability;
struct PqzAnonCustody;
struct PqzAnonCustodyAttest;
struct PqzAnonCustodyAttestation;
struct PqzAnonCustodyAttested;
struct PqzAnonCustodyCheck;
struct PqzAnonDelivery;
struct PqzAnonDepositHidden;
struct PqzAnonDepositPublic;
struct PqzAnonExclude;
struct PqzAnonGroupDepositHidden;
struct PqzAnonGroupDepositPublic;
struct PqzAnonHandoff;
struct PqzAnonNote;
struct PqzAnonNotes;
struct PqzAnonPayoutHandoff;
struct PqzAnonPostAspRoot;
struct PqzAnonRagequit;
struct PqzAnonRagequitHandoff;
struct PqzAnonRagequitProve;
struct PqzAnonRagequitSign;
struct PqzAnonRagequitTerms;
struct PqzAnonRelayer;
struct PqzAnonRequestAuth;
struct PqzAnonRequestReview;
struct PqzAnonScanRequest;
struct PqzAnonSpend;
struct PqzAnonTaxContinue;
struct PqzAnonTaxPaid;
struct PqzAnonTaxPay;
struct PqzAnonTaxTerms;
struct PqzAnonVersion;
struct PqzAnonVersions;
struct PqzAnonViewExport;
struct PqzAnonViewImport;
struct PqzAnonViewScope;
struct PqzAnonWithdraw;
struct PqzAnonWithdrawState;
struct PqzAuditLeg;
struct PqzAuditRead;
struct PqzAuditReadRequest;
struct PqzAuditTax;
struct PqzBalance;
struct PqzBalanceAll;
struct PqzBalanceRequest;
struct PqzHiddenFee;
struct PqzLeg;
struct PqzOwnerRollOver;
struct PqzReceived;
struct PqzReceivedPage;
struct PqzReceivedRequest;
struct PqzReceivedTax;
struct PqzScopedKeyRegistration;
struct PqzScopedKeyReview;
struct PqzSecondAuditor;
struct PqzSecondAuditorDisclosure;
struct PqzSecondAuditorDisclosureRequest;
struct PqzSecondAuditorEntry;
struct PqzSecondAuditorList;
struct PqzSecondAuditorListRequest;
struct PqzSecondAuditorOf;
struct PqzSecondAuditorPayer;
struct PqzSecondAuditorPlace;
struct PqzSecondAuditorRead;
struct PqzSecondAuditorReadRequest;
struct PqzSecondReview;
struct PqzShield;
struct PqzShieldPayer;
struct PqzSignerConfig;
struct PqzStoreConfig;
struct PqzTaxChange;
struct PqzTaxInvoiceRequest;
struct PqzTaxPayment;
struct PqzTaxReceivedPage;
struct PqzTaxReference;
struct PqzTaxReread;
struct PqzTaxReview;
struct PqzTaxSent;
struct PqzTaxSentAmounts;
struct PqzTaxSentPayment;
struct PqzTaxSentRequest;
struct PqzTransfer;
struct PqzTransferMulti;
struct PqzUnshield;
struct PqzUnshieldUnwrap;
struct PqzVerdictRequest;
struct PqzWrapShield;
struct ProfileSdkConfig;
struct ProfileSettings;
struct ProfilesConfig;
struct PublicWrapFacts;
struct PublicWrapPlaces;
struct PublicWraps;
struct PublicWrapsCreated;
struct Register;
struct RegisterArgs;
struct RegisterAttrs;
struct RegisterPqzScopedKey;
struct RegistrationBlob;
struct RegistrationGas;
struct RegistrationState;
struct RegistryJob;
struct RelayFee;
struct Remove;
struct RescueVault;
struct Restore;
struct ReviewField;
struct ReviewItem;
struct RevokeMandate;
struct SePublic;
struct SeedInfo;
struct SessionSet;
struct SetMandate;
struct SetPayee;
struct SignedOpBlob;
struct SignedOrder;
struct SignedRescue;
struct SmartOp;
struct StepGas;
struct StorePolicy;
struct StoredItem;
struct SubjectKeyArgs;
struct SubmitQuote;
struct TaxClassView;
struct TaxFit;
struct TaxInvoice;
struct TaxLanding;
struct TaxOpened;
struct TaxReceived;
struct TaxSellerMatch;
struct TokenBalance;
struct TokenInfo;
struct TradeOrder;
struct Transfer;
struct UaAcceptAdmin;
struct UaApproveDexRelease;
struct UaApproveRelease;
struct UaApproveTokenRelease;
struct UaCancelGrant;
struct UaCancelNonce;
struct UaCancelNonceFor;
struct UaCancelRate;
struct UaCreateDex;
struct UaCreateInstance;
struct UaCreateToken;
struct UaDeprecateDex;
struct UaDeprecateRelease;
struct UaDeprecateToken;
struct UaDisableAuditor;
struct UaDisableFeature;
struct UaDisableWrap;
struct UaEnableAuditor;
struct UaEnableFeature;
struct UaEnrolAuditorKey;
struct UaExecuteRate;
struct UaForceTransfer;
struct UaFreeze;
struct UaGrantRole;
struct UaLine;
struct UaMint;
struct UaMintToUA;
struct UaOperatorTransfer;
struct UaPause;
struct UaPqzCancelVerifier;
struct UaPqzRevokeVerifier;
struct UaPqzSetVerifier;
struct UaProposeRate;
struct UaPublishClassEnv;
struct UaPublishDexEnv;
struct UaPublishTokenEnv;
struct UaRecordOrder;
struct UaRenounceAdmin;
struct UaRenounceRole;
struct UaRetireConfTaxClass;
struct UaRevokeApproval;
struct UaRevokeOrder;
struct UaRevokeRole;
struct UaSetAllowed;
struct UaSetAuditorKey;
struct UaSetAuditorUA;
struct UaSetChainEntries;
struct UaSetClassKindEnabled;
struct UaSetCompliance;
struct UaSetConfFeeFloors;
struct UaSetConfMinAmt;
struct UaSetConfTaxAccount;
struct UaSetConfTaxClass;
struct UaSetDenied;
struct UaSetExchangeTarget;
struct UaSetFeeSplit;
struct UaSetGrant;
struct UaSetGroupAuditor;
struct UaSetKycProvider;
struct UaSetListedOnly;
struct UaSetMarket;
struct UaSetMaxSupply;
struct UaSetMaxWrapSupply;
struct UaSetProofStore;
struct UaSetTaxAccountOf;
struct UaSetTaxRate;
struct UaSetTaxRecipient;
struct UaSetTokenKindEnabled;
struct UaSetUaAuditor;
struct UaSetUaAuditorGroup;
struct UaSetVerifierFee;
struct UaSetWrapLimits;
struct UaSetWrapMember;
struct UaTransferAdmin;
struct UaUnfreeze;
struct UaUnpause;
struct UnsignedWrite;
struct Unwrap;
struct UnwrapLeg;
struct UnwrapToUa;
struct UpdateMsig;
struct UserProfileInfo;
struct WebAuthnArgs;
struct Wrap;
struct WrapLeg;
struct WrapOrder;
struct WrapOrderTerms;
struct WrapToUa;
struct ZetherAnonAspLists;
struct ZetherAnonAttempt;
struct ZetherAnonAudit;
struct ZetherAnonAuditDeposit;
struct ZetherAnonAuditLegValue;
struct ZetherAnonAuditRequest;
struct ZetherAnonAuditSpend;
struct ZetherAnonCredit;
struct ZetherAnonCustody;
struct ZetherAnonCustodyAttest;
struct ZetherAnonCustodyAttestation;
struct ZetherAnonCustodyAttested;
struct ZetherAnonCustodyCheck;
struct ZetherAnonCustodyDeposit;
struct ZetherAnonDelivery;
struct ZetherAnonDepositHidden;
struct ZetherAnonDepositPublic;
struct ZetherAnonExclude;
struct ZetherAnonGroupDeposit;
struct ZetherAnonNote;
struct ZetherAnonNotes;
struct ZetherAnonRagequit;
struct ZetherAnonRagequitHandoff;
struct ZetherAnonRagequitProve;
struct ZetherAnonRagequitSign;
struct ZetherAnonRagequitTerms;
struct ZetherAnonReference;
struct ZetherAnonRelayer;
struct ZetherAnonScanRequest;
struct ZetherAnonSetAspRoot;
struct ZetherAnonTaxCredit;
struct ZetherAnonTaxDetail;
struct ZetherAnonTaxPay;
struct ZetherAnonTaxPayment;
struct ZetherAnonVersion;
struct ZetherAnonVersions;
struct ZetherAnonViewExport;
struct ZetherAnonViewImport;
struct ZetherAnonViewScope;
struct ZetherAnonWithdraw;
struct ZetherAnonWithdrawHidden;
struct ZetherAnonWithdrawState;
struct ZetherAuditLeg;
struct ZetherAuditRead;
struct ZetherAuditReadRequest;
struct ZetherAuditTax;
struct ZetherBalance;
struct ZetherBalanceRequest;
struct ZetherHiddenFee;
struct ZetherKeyInfo;
struct ZetherLeg;
struct ZetherOwnerRollOver;
struct ZetherOwnerSetMode;
struct ZetherPaymentAuditor;
struct ZetherPaymentAuditors;
struct ZetherPoolRelease;
struct ZetherReceived;
struct ZetherReceivedPage;
struct ZetherRollOver;
struct ZetherRollOverBatch;
struct ZetherSecondAuditor;
struct ZetherSecondAuditorCheckRequest;
struct ZetherSecondAuditorChecked;
struct ZetherSecondAuditorDisclosure;
struct ZetherSecondAuditorDisclosureRequest;
struct ZetherSecondAuditorEntry;
struct ZetherSecondAuditorList;
struct ZetherSecondAuditorListRequest;
struct ZetherSecondAuditorOf;
struct ZetherSecondAuditorPayer;
struct ZetherSecondAuditorPlace;
struct ZetherSecondAuditorRead;
struct ZetherSecondAuditorReadRequest;
struct ZetherSecondReview;
struct ZetherShield;
struct ZetherTaxChange;
struct ZetherTaxCredits;
struct ZetherTaxCreditsRequest;
struct ZetherTaxInvoiceRequest;
struct ZetherTaxMatch;
struct ZetherTaxMeant;
struct ZetherTaxPayment;
struct ZetherTaxReceived;
struct ZetherTaxReference;
struct ZetherTaxReview;
struct ZetherTaxSent;
struct ZetherTaxSentPayment;
struct ZetherTaxSentRequest;
struct ZetherTransfer;
struct ZetherTransferMulti;
struct ZetherUnshield;
struct ZetherUnshieldUnwrap;
struct ZetherWrapShield;
struct AccountRow;
enum class AdminAct;
struct AnonExclusionValue;
struct AnonPayee;
enum class AnonReceiveCall;
struct AnonReceiveStep;
struct AnonReceiveTerm;
struct AuthError;
enum class Basis;
enum class Class;
struct CredentialKind;
struct DelaySentence;
struct EndpointAuth;
enum class EndpointList;
struct Event;
struct ExecuteCall;
struct ExportTarget;
enum class Family;
struct FamilyParams;
struct Finality;
struct GasFrom;
enum class HolderKind;
struct ImportSource;
enum class InFlight;
struct InvoiceCarrier;
enum class InvoiceSignature;
struct InvoiceSigner;
struct KeyRef;
enum class L1Fee;
struct MsigSlotValue;
struct NotNow;
struct NotPossible;
struct OpState;
struct PayBody;
enum class Policy;
struct PqzAnonAmount;
enum class PqzAnonApart;
struct PqzAnonAuditAmount;
struct PqzAnonAuditLink;
struct PqzAnonCarrier;
enum class PqzAnonCustodian;
struct PqzAnonCustodyRecord;
enum class PqzAnonExit;
struct PqzAnonLinkAgain;
enum class PqzAnonNoteChange;
struct PqzAnonNoteId;
enum class PqzAnonNoteState;
struct PqzAnonOwed;
struct PqzAnonOwedBy;
enum class PqzAnonOwedExit;
enum class PqzAnonOwes;
enum class PqzAnonOwnSteps;
struct PqzAnonPayout;
struct PqzAnonStepTwo;
struct PqzAnonTaxNext;
enum class PqzAnonTier;
struct PqzAnonVersionUse;
enum class PqzAuditEntry;
struct PqzAuditPaid;
struct PqzReceivedFrom;
enum class PqzSecondAuditorForm;
struct PqzTaxPay;
enum class PqzTaxRole;
enum class PqzTaxSeal;
enum class PqzUnread;
enum class Presence;
enum class ProfilePart;
struct ProfileUnlock;
struct PublicWrapResult;
enum class PublicWrapWarning;
struct RescueOp;
enum class ScopedKeyStage;
struct SdkError;
struct Setting;
struct SlotKey;
struct SmartCall;
enum class Source;
struct StoreError;
struct SubmitPath;
struct TaxChoice;
enum class TaxDifference;
enum class TaxFitOffer;
struct TaxKnown;
struct TaxSentReference;
struct Unlock;
enum class WrapKind;
struct ZetherAnonAmount;
struct ZetherAnonAuditAmount;
struct ZetherAnonAuditLegAmount;
struct ZetherAnonAuditLink;
enum class ZetherAnonCustodian;
struct ZetherAnonCustodyRecord;
enum class ZetherAnonExit;
enum class ZetherAnonLeg;
enum class ZetherAnonNoteChange;
struct ZetherAnonNoteRef;
enum class ZetherAnonNoteState;
struct ZetherAnonTaxReference;
enum class ZetherAnonTier;
struct ZetherAnonVersionUse;
enum class ZetherAuditEntry;
struct ZetherAuditLine;
struct ZetherAuditPaid;
enum class ZetherAuditorChoice;
struct ZetherAuditorOf;
struct ZetherReceivedFrom;
enum class ZetherSecondAuditorForm;
struct ZetherTaxPay;
enum class ZetherTaxReceiver;
enum class ZetherTaxSeal;
typedef bool AllowOpaqueCall;
typedef AnonExclusionValue AnonExclusion;
typedef std::unordered_map<std::string, ChainSettings> ChainSettingsMap;
typedef bool ConfirmDeleteUnbacked;
typedef bool ConfirmDeleteUnreadable;
typedef bool ConfirmPurgeTombstones;
typedef bool ConfirmRebuildIndex;
typedef MsigSlotValue MsigSlot;
typedef std::string Secret;
typedef std::string Value;
typedef ZetherAnonAuditLegValue ZetherAnonAuditLeg;


/**
 * The public wrap kinds (PWR-0003): `zether` makes the factory's kind 3, `pqz` its kind 5.
 */
enum class WrapKind: int32_t {
    kZether = 1,
    kPqz = 2
};


/**
 * The exit a note's state names.
 */
enum class PqzAnonExit: int32_t {
    /**
     * this wallet's ragequit, as the label's depositor
     */
    kRagequit = 1,
    /**
     * the depositor's ragequit
     */
    kDepositor = 2,
    /**
     * under `LINEAGE`: the depositor's ragequit on the owner's handoff
     */
    kCooperative = 3
};

namespace uniffi {
struct FfiConverterPqzAnonPayout;
} // namespace uniffi

/**
 * Where a withdraw pays.
 */
struct PqzAnonPayout {
    friend uniffi::FfiConverterPqzAnonPayout;
    /**
     * `amount` to the public balance of the recipient, `0x` + 64 hex
     */
    struct kPublic {
        std::string recipient;
    };
    /**
     * a hidden credit of the payee's PQZ account, by its payment request with a payout-key bundle (PQP-0092), as JSON text
     */
    struct kHidden {
        std::string request;
    };
    PqzAnonPayout(kPublic variant): variant(variant) {}
    PqzAnonPayout(kHidden variant): variant(variant) {}

    PqzAnonPayout(const PqzAnonPayout &other): variant(other.variant) {}
    PqzAnonPayout(PqzAnonPayout &&other): variant(std::move(other.variant)) {}

    PqzAnonPayout &operator=(const PqzAnonPayout &other) {
        variant = other.variant;
        return *this;
    }

    PqzAnonPayout &operator=(PqzAnonPayout &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kPublic, kHidden> &get_variant() const {
        return variant;
    }

private:
    std::variant<kPublic, kHidden> variant;

    PqzAnonPayout();
};


namespace uniffi {
    struct FfiConverterRegistryWrite;
} // namespace uniffi

/**
 * A registry write as the user reviews it (spec §7, §13.1): opaque, kept in the SDK's table; it holds public data only
 * (the PoP binds no caller). `submit_registry_write` sends exactly its calldata to the chain profile's registry.
 */
struct RegistryWrite {
    friend uniffi::FfiConverterRegistryWrite;

    RegistryWrite() = delete;

    RegistryWrite(RegistryWrite &&) = delete;

    RegistryWrite &operator=(const RegistryWrite &) = delete;
    RegistryWrite &operator=(RegistryWrite &&) = delete;

    ~RegistryWrite();
    std::string calldata();
    std::string chain();
    std::string entry();
    std::string id();
    KeyRef payer();
    /**
     * A registration carrying its PQZ key's proof: one transaction or two, each step's gas (owner 2026-11-20).
     */
    std::optional<RegistrationGas> registration_gas();
    std::vector<ReviewField> review();
    std::string ua();

    private:
    RegistryWrite(const RegistryWrite &);

    RegistryWrite(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};


/**
 * Where an entry was read (SAU-0077).
 */
struct ZetherSecondAuditorPlace {
    std::string chain;
    std::string chain_uid;
    std::string token;
    /**
     * `true`, a payout of the pool: the chain and the token are where this SDK read it, and nothing in the entry names them.
     * `false`: the entry's reference holds them. No statement to anyone else either way: that is the disclosure
     */
    bool of_the_read;
    std::string entry_ref;
    /**
     * the block the payment landed in
     */
    uint64_t landed_block;
    /**
     * the final block all of it was read at, and the nodes that served it
     */
    uint64_t block;
    std::string block_hash;
    std::vector<std::string> sources;
};


/**
 * One real recipient of a multi-recipient transfer: a registered Zether UA and its amount.
 */
struct ZetherLeg {
    std::string to_ua;
    std::string amount;
};


/**
 * Who a verified role lets do what.
 */
enum class PqzAnonCustodian: int32_t {
    /**
     * the attested member alone, with its own seed
     */
    kMember = 1,
    /**
     * the payee of the deposit
     */
    kPayee = 2,
    /**
     * the `msig`, by its threshold
     */
    kGroup = 3,
    /**
     * the record is no deposit
     */
    kNobody = 4
};


/**
 * The KEM key of version 0 a hash-commit registration carries beside its arguments.
 */
struct KemRecord {
    uint64_t version;
    /**
     * `0x` hex: `mlkemEk ‖ x25519` (`scaas-ua` `kem_pk`)
     */
    std::string kem_pk;
};


/**
 * An order as it was signed: a `TradeOrder`'s 13 named fields, `from` and `destination` 32-byte ids for a SCaaS sell token's
 * `UATradeOrder`, addresses for an outside token's.
 */
struct OrderTerms {
    std::string from;
    std::string receive_token;
    std::string amount;
    std::string receive_amount;
    std::string min_fill;
    std::string fee;
    std::string relayer;
    std::string dex;
    std::string destination;
    uint8_t flags;
    std::string batch;
    std::string nonce;
    std::string valid_until;
};


/**
 * The second auditor a payment names, as its receiver reads it out of the record. A receiver compares it with the one it agreed on, before
 * it delivers: another one, or none, is told apart here alone.
 */
struct ZetherSecondAuditorOf {
    std::string ua;
    /**
     * the token's own auditor has its copy too
     */
    bool state_copy;
    /**
     * the payment's reference, 32 bytes; 0: the payer gave none
     */
    std::string pay_id;
};


enum class Policy: int32_t {
    kFailover = 1,
    kStrictMajority = 2
};


/**
 * What an entry is.
 */
enum class PqzAuditEntry: int32_t {
    /**
     * a transfer to one recipient
     */
    kSingle = 1,
    /**
     * a transfer in the format of several recipients, decoys among them
     */
    kMulti = 2,
    /**
     * a payment with tax
     */
    kTaxed = 3
};


/**
 * A part of the payment that differs from the invoice, or that could not be compared.
 */
enum class TaxDifference: int32_t {
    /**
     * another payment reference than the invoice's
     */
    kReference = 1,
    /**
     * another net than the invoice's price
     */
    kAmount = 2,
    /**
     * the net was not opened
     */
    kAmountNotOpened = 3,
    /**
     * the class of the landing does not match the invoice under the words of the landing
     */
    kClass = 4,
    /**
     * the tax the seller read is not the invoice's
     */
    kTax = 5
};

namespace uniffi {
struct FfiConverterTaxKnown;
} // namespace uniffi

/**
 * What the seller knows of the tax paid, in shielded units.
 */
struct TaxKnown {
    friend uniffi::FfiConverterTaxKnown;
    /**
     * an exact rate: the proof fixes the tax of the net opened
     */
    struct kExact {
        uint64_t tax;
    };
    /**
     * read by the seller's own opening
     */
    struct kOpened {
        uint64_t tax;
    };
    /**
     * within these two, and no more is known: never the invoice's figure
     */
    struct kBound {
        uint64_t least;
        uint64_t most;
    };
    /**
     * the net was not read
     */
    struct kUnknown {
    };
    TaxKnown(kExact variant): variant(variant) {}
    TaxKnown(kOpened variant): variant(variant) {}
    TaxKnown(kBound variant): variant(variant) {}
    TaxKnown(kUnknown variant): variant(variant) {}

    TaxKnown(const TaxKnown &other): variant(other.variant) {}
    TaxKnown(TaxKnown &&other): variant(std::move(other.variant)) {}

    TaxKnown &operator=(const TaxKnown &other) {
        variant = other.variant;
        return *this;
    }

    TaxKnown &operator=(TaxKnown &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kExact, kOpened, kBound, kUnknown> &get_variant() const {
        return variant;
    }

private:
    std::variant<kExact, kOpened, kBound, kUnknown> variant;

    TaxKnown();
};


/**
 * A platform key's access policy (biometry of the current enrollment, invalidated by a new one: research decision 8).
 */
struct KeyPolicy {
    bool biometry_current_set;
    bool invalidated_by_enrollment;
};

namespace uniffi {
struct FfiConverterSlotKey;
} // namespace uniffi

/**
 * A slot's key: `KeyRef` without the slots of an `msig` (a slot's key is never one, spec §7).
 */
struct SlotKey {
    friend uniffi::FfiConverterSlotKey;
    struct kUa {
        std::string seed;
        uint16_t kind;
        uint32_t account;
        uint32_t index;
    };
    struct kNative {
        std::string seed;
        std::string network;
        uint32_t index;
    };
    struct kImported {
        std::string seed;
        std::string network;
        uint32_t index;
    };
    struct kKey {
        std::string seed;
        std::string id;
    };
    /**
     * refused at signing (`Argument`)
     */
    struct kMsig {
        std::string ua;
    };
    /**
     * a `bls12381-multi` group's member key (as `KeyRef::BlsMulti`)
     */
    struct kBlsMulti {
        std::string seed;
        uint32_t account;
        uint32_t index;
        std::string key_data;
    };
    /**
     * another party's signer (as `KeyRef::Signed`, a hand-off): never a slot's key, refused at signing
     */
    struct kSigned {
        std::string signer;
    };
    SlotKey(kUa variant): variant(variant) {}
    SlotKey(kNative variant): variant(variant) {}
    SlotKey(kImported variant): variant(variant) {}
    SlotKey(kKey variant): variant(variant) {}
    SlotKey(kMsig variant): variant(variant) {}
    SlotKey(kBlsMulti variant): variant(variant) {}
    SlotKey(kSigned variant): variant(variant) {}

    SlotKey(const SlotKey &other): variant(other.variant) {}
    SlotKey(SlotKey &&other): variant(std::move(other.variant)) {}

    SlotKey &operator=(const SlotKey &other) {
        variant = other.variant;
        return *this;
    }

    SlotKey &operator=(SlotKey &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kUa, kNative, kImported, kKey, kMsig, kBlsMulti, kSigned> &get_variant() const {
        return variant;
    }

private:
    std::variant<kUa, kNative, kImported, kKey, kMsig, kBlsMulti, kSigned> variant;

    SlotKey();
};


/**
 * A token of a chain profile's reviewed list (spec §8.2).
 */
struct ListedToken {
    /**
     * EVM: `0x` + 40 hex; another family: its token id as text, checked by the family's form (spec §8.7; a NEAR account)
     */
    std::string address;
    std::string symbol;
    uint8_t decimals;
};


/**
 * `KemKey`, named.
 */
struct KemArgs {
    uint8_t scheme;
    std::string mlkem_ek;
    std::string x25519;
};


/**
 * A position in a chain's logs: a page holds items strictly older than it.
 */
struct Cursor {
    uint64_t block;
    uint64_t log_index;
};

namespace uniffi {
struct FfiConverterPayBody;
} // namespace uniffi

/**
 * The `PayMeta` body by schema (pay-meta-tax spec §7.1), named.
 */
struct PayBody {
    friend uniffi::FfiConverterPayBody;
    struct kNone {
    };
    struct kNote {
        std::string note;
    };
    struct kCreditorRef {
        std::string creditor_ref;
        uint64_t due_date;
    };
    struct kBoundCall {
        std::string chain_id;
        std::string target;
        std::string call_hash;
    };
    struct kCiphertext {
        std::string ciphertext;
    };
    PayBody(kNone variant): variant(variant) {}
    PayBody(kNote variant): variant(variant) {}
    PayBody(kCreditorRef variant): variant(variant) {}
    PayBody(kBoundCall variant): variant(variant) {}
    PayBody(kCiphertext variant): variant(variant) {}

    PayBody(const PayBody &other): variant(other.variant) {}
    PayBody(PayBody &&other): variant(std::move(other.variant)) {}

    PayBody &operator=(const PayBody &other) {
        variant = other.variant;
        return *this;
    }

    PayBody &operator=(PayBody &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kNone, kNote, kCreditorRef, kBoundCall, kCiphertext> &get_variant() const {
        return variant;
    }

private:
    std::variant<kNone, kNote, kCreditorRef, kBoundCall, kCiphertext> variant;

    PayBody();
};


/**
 * The exit a note's state names (ZAP-0078).
 */
enum class ZetherAnonExit: int32_t {
    kRagequit = 1,
    kCooperative = 2
};


/**
 * Whether the payment carries its reference (`payNo` with its salt) sealed, and to whom.
 */
enum class PqzTaxSeal: int32_t {
    /**
     * not carried: the buyer hands `payNo` and the salt to the seller
     */
    kHandedOver = 1,
    /**
     * in an envelope to the payee
     */
    kPayee = 2,
    /**
     * in an envelope to the payee and one to its tax account
     */
    kPayeeAndTaxAccount = 3
};


/**
 * One entry for its second auditor to read.
 */
struct ZetherSecondAuditorReadRequest {
    /**
     * the seed and its Zether account whose key is the second auditor's
     */
    std::string seed;
    uint32_t account;
    std::string chain;
    std::string token;
    /**
     * the payment's reference, as the list gives it
     */
    std::string entry_ref;
    /**
     * the BSGS table and bound bits (`None`: the facade's defaults for this target)
     */
    std::optional<uint32_t> table_bits;
    std::optional<uint32_t> bound_bits;
};


/**
 * What a payment with a second auditor is.
 */
enum class ZetherSecondAuditorForm: int32_t {
    /**
     * from a balance, to one recipient or several
     */
    kTransfer = 1,
    /**
     * from a balance, with tax
     */
    kTaxed = 2,
    /**
     * a hidden payout of the token's pool
     */
    kPoolWithdraw = 3,
    /**
     * a taxed payment from the token's pool
     */
    kPoolTaxed = 4
};


/**
 * One step of a registration carrying its PQZ key's proof as quoted at prepare (owner 2026-11-20).
 */
struct StepGas {
    /**
     * `register` (or `registerWebAuthn`, `registerMsig`), with or without the proof, or `storePqzPop`
     */
    std::string entry;
    /**
     * the step's gas limit: max(the node's estimate, the gas table's figure), the table's with the intrinsic cost, the
     * calldata and the margin; `None` where neither is known yet (a later step is not estimated before the one before it
     * landed)
     */
    std::optional<uint64_t> gas;
    /**
     * the bound of its regular part (EIP-8037): the table's, plus the estimate's excess over the table's figure (review B-1);
     * the estimate, whole, where the table has no row
     */
    std::optional<uint64_t> regular_gas;
};


/**
 * Where a scoped key's registration is.
 */
enum class ScopedKeyStage: int32_t {
    /**
     * its record is not on the chain at a final block: the first write is to be posted
     */
    kRecord = 1,
    /**
     * its record is: the second write is to be posted
     */
    kProof = 2,
    /**
     * both are
     */
    kLanded = 3,
    /**
     * the first write's last block is final without its record
     */
    kExpired = 4,
    /**
     * another record holds this version
     */
    kSuperseded = 5
};


/**
 * Why a note is held apart, never swept with others and never counted (PQP-0093).
 */
enum class PqzAnonApart: int32_t {
    /**
     * it pays no request this handle issued
     */
    kUnrequested = 1,
    /**
     * its nullifier is that of another note shown here: one spend ends both
     */
    kDuplicateNullifier = 2
};


/**
 * The tax record's public parts. The legs are the net, the tax and, with a fee payee, the hidden fee, in this order.
 */
struct ZetherAuditTax {
    uint8_t tax_class;
    std::string payee;
    std::string tax_account;
    /**
     * `None`: no hidden fee
     */
    std::optional<std::string> fee_payee;
    std::string pay_id;
};


/**
 * What the owner hands to the depositor: the `PqzPoolRagequit` it proved over, every field, and the proof (PQP-0116).
 */
struct PqzAnonRagequitHandoff {
    std::string chain_uid;
    std::string token;
    std::string depositor;
    uint64_t deposit_no;
    uint32_t leaf_index;
    /**
     * `0x` + 128 hex
     */
    std::string nullifier;
    /**
     * 1, the public one
     */
    uint8_t payout;
    std::string amount;
    uint64_t key_version;
    std::string salt;
    std::string openings_hash;
    uint64_t valid_until_block;
    std::string proof;
};


/**
 * The posted ASP roots' leaf lists a caller hands a scan (`NAMED_ASP`; PQP-0038, PQP-0092): the SDK fetches none.
 */
struct PqzAnonAspLists {
    /**
     * the most bytes a list may have, checked before any is parsed
     */
    uint64_t limit;
    /**
     * each list whole, `0x` + hex of its records `u32be(position) ‖ label`, a label of 64 bytes
     */
    std::vector<std::string> lists;
};


/**
 * A decrypted PQZ balance, for the holder only.
 */
struct PqzBalance {
    /**
     * the smallest unit, decimal: what a debit at this block may spend (the account and the window `[rolled, p)`)
     */
    std::string amount;
    /**
     * the final block the words were read at
     */
    uint64_t block;
    /**
     * the window's end and the UA's `sendCounter` at that block
     */
    uint64_t p;
    uint64_t send_counter;
};


/**
 * A write for the application's own server to post as a job (`POST /v1/jobs`, kind `call`; NODE-JOB-0028), which names its own
 * deadline and credential there: this SDK holds neither. Every field is public data. Whoever posts it can land it or delay it, and can
 * change nothing: the registry checks the signature over every argument, and the proof against the record.
 */
struct RegistryJob {
    /**
     * `setPqzScopedKey` or `storePqzScopedPop`
     */
    std::string entry;
    /**
     * the registry the write goes to
     */
    std::string contract;
    /**
     * every argument by its name, as JSON
     */
    std::string args;
    /**
     * the last block the registry takes it in; `None`: it has none
     */
    std::optional<uint64_t> valid_until_block;
};


/**
 * The act a freeze record's or the pause's latest reference is of.
 */
enum class AdminAct: int32_t {
    kFreeze = 1,
    kUnfreeze = 2,
    /**
     * a record-backed freeze ended by its order's revocation
     */
    kRevocation = 3,
    kPause = 4,
    kUnpause = 5
};


/**
 * Something that fits this chain where the payment asked for does not; a taxed payment's but for the last.
 */
enum class TaxFitOffer: int32_t {
    /**
     * the same payment without a hidden fee: sent by the buyer itself, or relayed for a public fee
     */
    kWithoutHiddenFee = 1,
    /**
     * the same payment without its envelopes
     */
    kWithoutEnvelope = 2,
    /**
     * the same payment without its sealed reference
     */
    kWithoutReference = 3,
    /**
     * a Zether payment to the same recipients and decoys by its compact entry (`prepare_zether_transfer_compact`)
     */
    kCompact = 4
};


/**
 * The payee's signature over an invoice's fields, by a key of its own.
 */
struct InvoiceSigned {
    /**
     * the key's kind
     */
    uint16_t kind;
    /**
     * the public key and the signature, `0x` hex
     */
    std::string key;
    std::string signature;
};


/**
 * The first marker of `remove`.
 */
struct ConfirmRemove {
};


/**
 * Where an entry was read (SAU-0077): its reference holds the chain and the token, which this SDK recomputed it over.
 */
struct PqzSecondAuditorPlace {
    std::string chain;
    std::string chain_uid;
    std::string token;
    std::string entry_ref;
    /**
     * the block the payment landed in
     */
    uint64_t landed_block;
    /**
     * the final block all of it was read at, and the nodes that served it
     */
    uint64_t block;
    std::string block_hash;
    std::vector<std::string> sources;
};


/**
 * One chain's native cost cap (`Limits::max_native_cost`).
 */
struct NativeCap {
    /**
     * the chain profile's key
     */
    std::string chain;
    /**
     * decimal, the chain's smallest unit (stroops on Soroban)
     */
    std::string max;
};

namespace uniffi {
struct FfiConverterZetherAnonVersionUse;
} // namespace uniffi

/**
 * What a listed version is for this wallet.
 */
struct ZetherAnonVersionUse {
    friend uniffi::FfiConverterZetherAnonVersionUse;
    /**
     * to this token of the chain; `point` the block its key landed at (absent when the logs are not served) and `earlier`
     * the shared versions listed before it, under which the token may have received: display data alone
     */
    struct kDedicated {
        std::string token;
        std::optional<uint64_t> point;
        std::vector<uint64_t> earlier;
    };
    /**
     * to a token of another chain alone
     */
    struct kDedicatedElsewhere {
    };
    /**
     * every token no dedication names
     */
    struct kShared {
    };
    /**
     * not confirmed here
     */
    struct kUnconfirmed {
    };
    ZetherAnonVersionUse(kDedicated variant): variant(variant) {}
    ZetherAnonVersionUse(kDedicatedElsewhere variant): variant(variant) {}
    ZetherAnonVersionUse(kShared variant): variant(variant) {}
    ZetherAnonVersionUse(kUnconfirmed variant): variant(variant) {}

    ZetherAnonVersionUse(const ZetherAnonVersionUse &other): variant(other.variant) {}
    ZetherAnonVersionUse(ZetherAnonVersionUse &&other): variant(std::move(other.variant)) {}

    ZetherAnonVersionUse &operator=(const ZetherAnonVersionUse &other) {
        variant = other.variant;
        return *this;
    }

    ZetherAnonVersionUse &operator=(ZetherAnonVersionUse &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kDedicated, kDedicatedElsewhere, kShared, kUnconfirmed> &get_variant() const {
        return variant;
    }

private:
    std::variant<kDedicated, kDedicatedElsewhere, kShared, kUnconfirmed> variant;

    ZetherAnonVersionUse();
};


/**
 * A relayer's fee paid inside the payment, its amount hidden from everyone but the relayer (and the auditor): decimal shielded
 * units. An amount of 0 is no fee, and the payment carries none.
 */
struct PqzHiddenFee {
    std::string payee;
    std::string amount;
};


/**
 * `PqzPoolCustody` and the member's signature (PQP-0112): off-chain evidence of who built a record.
 */
struct PqzAnonCustodyAttestation {
    std::string msig;
    std::string member;
    uint8_t role;
    std::string record_digest;
    std::string signature;
};


/**
 * The payer's `UASig` over the payment (no members).
 */
struct PayerAuth {
    /**
     * `0x` hex; `0x` for a native id
     */
    std::string key_data;
    std::string signature;
};


/**
 * A chain family (the `scaas-rpc` readers'). Hedera is `Evm` with its chain id.
 */
enum class Family: int32_t {
    kEvm = 1,
    kSoroban = 2,
    kSolana = 3,
    kNear = 4,
    kAlgorand = 5,
    kAptos = 6,
    kSui = 7,
    kCosmos = 8,
    kTon = 9
};


/**
 * A view key's tier (ZAP-0087).
 */
enum class ZetherAnonTier: int32_t {
    /**
     * every note and spend, watched
     */
    kFull = 1,
    /**
     * the received notes alone, every version's or one version's
     */
    kIncoming = 2
};

namespace uniffi {
struct FfiConverterZetherAuditPaid;
} // namespace uniffi

/**
 * Who a leg pays.
 */
struct ZetherAuditPaid {
    friend uniffi::FfiConverterZetherAuditPaid;
    /**
     * the account of the key the leg is stored under
     */
    struct kAccount {
        std::string ua;
    };
    /**
     * the token's pool, by a hidden deposit: its key is no account's
     */
    struct kPool {
    };
    ZetherAuditPaid(kAccount variant): variant(variant) {}
    ZetherAuditPaid(kPool variant): variant(variant) {}

    ZetherAuditPaid(const ZetherAuditPaid &other): variant(other.variant) {}
    ZetherAuditPaid(ZetherAuditPaid &&other): variant(std::move(other.variant)) {}

    ZetherAuditPaid &operator=(const ZetherAuditPaid &other) {
        variant = other.variant;
        return *this;
    }

    ZetherAuditPaid &operator=(ZetherAuditPaid &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kAccount, kPool> &get_variant() const {
        return variant;
    }

private:
    std::variant<kAccount, kPool> variant;

    ZetherAuditPaid();
};

namespace uniffi {
struct FfiConverterPqzAnonAmount;
} // namespace uniffi

/**
 * A pool amount (PQP-0117 "Display states"), the smallest unit, decimal: known; `unknown`, never to be counted; or
 * `unverified`, a hidden amount read on a line of unknown value.
 */
struct PqzAnonAmount {
    friend uniffi::FfiConverterPqzAnonAmount;
    struct kValue {
        std::string amount;
    };
    struct kUnknown {
    };
    struct kUnverified {
        std::string amount;
    };
    PqzAnonAmount(kValue variant): variant(variant) {}
    PqzAnonAmount(kUnknown variant): variant(variant) {}
    PqzAnonAmount(kUnverified variant): variant(variant) {}

    PqzAnonAmount(const PqzAnonAmount &other): variant(other.variant) {}
    PqzAnonAmount(PqzAnonAmount &&other): variant(std::move(other.variant)) {}

    PqzAnonAmount &operator=(const PqzAnonAmount &other) {
        variant = other.variant;
        return *this;
    }

    PqzAnonAmount &operator=(PqzAnonAmount &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kValue, kUnknown, kUnverified> &get_variant() const {
        return variant;
    }

private:
    std::variant<kValue, kUnknown, kUnverified> variant;

    PqzAnonAmount();
};

namespace uniffi {
struct FfiConverterZetherAnonAuditLink;
} // namespace uniffi

/**
 * A spend's auditor link.
 */
struct ZetherAnonAuditLink {
    friend uniffi::FfiConverterZetherAnonAuditLink;
    /**
     * the spend's deposit, `0x` + 64 hex
     */
    struct kLabel {
        std::string label;
    };
    /**
     * a link to none of the pool's labels
     */
    struct kUnlisted {
    };
    /**
     * the spend carries no link
     */
    struct kAbsent {
    };
    /**
     * as [`ZetherAnonAuditAmount::Refused`]
     */
    struct kRefused {
    };
    ZetherAnonAuditLink(kLabel variant): variant(variant) {}
    ZetherAnonAuditLink(kUnlisted variant): variant(variant) {}
    ZetherAnonAuditLink(kAbsent variant): variant(variant) {}
    ZetherAnonAuditLink(kRefused variant): variant(variant) {}

    ZetherAnonAuditLink(const ZetherAnonAuditLink &other): variant(other.variant) {}
    ZetherAnonAuditLink(ZetherAnonAuditLink &&other): variant(std::move(other.variant)) {}

    ZetherAnonAuditLink &operator=(const ZetherAnonAuditLink &other) {
        variant = other.variant;
        return *this;
    }

    ZetherAnonAuditLink &operator=(ZetherAnonAuditLink &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kLabel, kUnlisted, kAbsent, kRefused> &get_variant() const {
        return variant;
    }

private:
    std::variant<kLabel, kUnlisted, kAbsent, kRefused> variant;

    ZetherAnonAuditLink();
};


/**
 * A verify row's registry-line columns (spec 2026-11-19-registry-verify-only-kinds §12, CTR-UA-0065; §13 Gas): the row is
 * keyed by chain (the table it is in), registry address and signer kind; the verify path, the depth and the write path are
 * columns. Within one table no two verify rows share signer, registry, path, depth and write.
 */
struct GasLine {
    /**
     * the registry the row was measured through (`0x` + 40 hex): a quote bound to it takes it first; `None`: a row of no one
     * registry
     */
    std::optional<std::string> registry;
    /**
     * `cache`, `precompile` or `fallback` (the holder's verdict after the verify-only verifier gave no answer, §5); `None`:
     * the holder's own check
     */
    std::optional<std::string> path;
    /**
     * the generations between the registry asked and the holder (0: the registry holds the record), at most 15
     */
    uint8_t depth;
    /**
     * the write path of W1 (a registry write whose signature the holder checks), never a consumer operation's quote
     */
    bool write;
};


/**
 * Which leg of a payment a credit is.
 */
enum class ZetherTaxReceiver: int32_t {
    /**
     * the net
     */
    kPayee = 1,
    /**
     * the tax
     */
    kTaxAccount = 2,
    /**
     * the hidden fee
     */
    kFeePayee = 3
};

namespace uniffi {
struct FfiConverterPqzAuditPaid;
} // namespace uniffi

/**
 * Who a leg pays.
 */
struct PqzAuditPaid {
    friend uniffi::FfiConverterPqzAuditPaid;
    struct kAccount {
        std::string ua;
    };
    /**
     * the token's pool, by a hidden deposit
     */
    struct kPool {
    };
    PqzAuditPaid(kAccount variant): variant(variant) {}
    PqzAuditPaid(kPool variant): variant(variant) {}

    PqzAuditPaid(const PqzAuditPaid &other): variant(other.variant) {}
    PqzAuditPaid(PqzAuditPaid &&other): variant(std::move(other.variant)) {}

    PqzAuditPaid &operator=(const PqzAuditPaid &other) {
        variant = other.variant;
        return *this;
    }

    PqzAuditPaid &operator=(PqzAuditPaid &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kAccount, kPool> &get_variant() const {
        return variant;
    }

private:
    std::variant<kAccount, kPool> variant;

    PqzAuditPaid();
};


/**
 * One log naming the account in an indexed field.
 */
struct HistoryItem {
    uint64_t block;
    std::string tx_hash;
    uint64_t log_index;
    /**
     * the token that emitted it, `0x` + 40 hex lower case
     */
    std::string contract;
    /**
     * `UATransfer`, `Transfer`, `PaymentSettled`, `Wrapped`, `Unwrapped`, `UnwrappedToUA`, else `unknown`
     */
    std::string event;
    std::vector<std::string> topics;
    std::string data;
};


/**
 * The posted ASP roots' leaf lists a caller hands a scan (`NAMED_ASP`; ZAP-0056): the SDK fetches none.
 */
struct ZetherAnonAspLists {
    /**
     * the most bytes a list may have (ZAP-0026 "the size limit the wallet sets"), checked before any is parsed
     */
    uint64_t limit;
    /**
     * each list whole, `0x` + hex of its records `u32be(position) ‖ Fr32be(label)`
     */
    std::vector<std::string> lists;
};


/**
 * A way out of a fee below every quote (PQP-0093), each only on the person's word.
 */
enum class PqzAnonOwedExit: int32_t {
    /**
     * [`PqzAnonOwedBy::Anyone`], sent from the recipient's own account
     */
    kRecipientsAccount = 1,
    /**
     * [`PqzAnonOwedBy::Anyone`], sent from an account the person names
     */
    kNamedAccount = 2,
    /**
     * [`PqzAnonOwedBy::Own`]
     */
    kNamedRelayer = 3,
    /**
     * a later quote
     */
    kWait = 4
};

namespace uniffi {
struct FfiConverterGasFrom;
} // namespace uniffi

/**
 * Where a part of a quote's gas figure came from (owner 2026-11-19), so the app and the operator see a figure not measured on
 * the chain.
 */
struct GasFrom {
    friend uniffi::FfiConverterGasFrom;
    /**
     * a row of the chain profile, measured on that chain
     */
    struct kChain {
    };
    /**
     * a row of the named module table, the chain profile having opted in
     */
    struct kModule {
        std::string v1;
    };
    /**
     * a row of the SCaaS reference table, the chain profile having opted in; not measured on this chain
     */
    struct kReference {
    };
    /**
     * the figure the app passed on the call
     */
    struct kApp {
    };
    /**
     * a native send's own estimate (`eth_estimateGas`, a plain transfer's too)
     */
    struct kEstimate {
    };
    GasFrom(kChain variant): variant(variant) {}
    GasFrom(kModule variant): variant(variant) {}
    GasFrom(kReference variant): variant(variant) {}
    GasFrom(kApp variant): variant(variant) {}
    GasFrom(kEstimate variant): variant(variant) {}

    GasFrom(const GasFrom &other): variant(other.variant) {}
    GasFrom(GasFrom &&other): variant(std::move(other.variant)) {}

    GasFrom &operator=(const GasFrom &other) {
        variant = other.variant;
        return *this;
    }

    GasFrom &operator=(GasFrom &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kChain, kModule, kReference, kApp, kEstimate> &get_variant() const {
        return variant;
    }

private:
    std::variant<kChain, kModule, kReference, kApp, kEstimate> variant;

    GasFrom();
};


/**
 * A deposit's delivery record (ZAP-0055), its named fields; every one empty and `kem_scheme` 0: none is written.
 */
struct ZetherAnonDelivery {
    uint8_t kem_scheme;
    std::string kem_ct;
    std::string sealed_note;
    std::string creator_memo;
};


/**
 * A version of the UA dedicated to a pool: `token` of the chain `chain_uid` receives under `version` alone (ZAP-0087, PQP-0126).
 */
struct AnonDedication {
    /**
     * `0x` hex
     */
    std::string chain_uid;
    std::string token;
    uint64_t version;
};


/**
 * Who shielded, and how much, in shielded units.
 */
struct PqzShieldPayer {
    std::string payer;
    /**
     * decimal
     */
    std::string amount;
};


/**
 * What a carrier holds in the place of the payee's signature: bytes there or not, never whether they are good.
 */
enum class InvoiceSignature: int32_t {
    kAbsent = 1,
    /**
     * in the invoice's `signed`, for the invoice's check
     */
    kPresent = 2,
    /**
     * one this SDK has no check for (a group's, or a key whose UA under no kind is the payee): not in `signed`, so whoever goes on treats the invoice as
     * one that is not signed
     */
    kUncheckable = 3
};


/**
 * What a `Consumed` or `Expired` rests on (CLI-RPC-0009, owner 2026-11-17, T13 S7; review T26 B-14): the strict majority's agreed
 * read at the `finalized` block, or endpoint 0's alone under `failover`.
 */
enum class Basis: int32_t {
    kMajority = 1,
    kOneEndpoint = 2
};

namespace uniffi {
struct FfiConverterPqzAnonVersionUse;
} // namespace uniffi

/**
 * What a registered version is for.
 */
struct PqzAnonVersionUse {
    friend uniffi::FfiConverterPqzAnonVersionUse;
    /**
     * to this pool alone; for one of the chain asked about, `point` the block its key landed at (absent when the logs are not
     * served) and `earlier` the shared versions listed before it, under which the token may have received: display data the
     * wallet has and an imported key does not
     */
    struct kDedicated {
        std::string chain_uid;
        std::string token;
        std::optional<uint64_t> point;
        std::vector<uint64_t> earlier;
    };
    struct kShared {
    };
    /**
     * the key's bytes do not know it: nothing is issued on this chain until a new export
     */
    struct kUnconfirmed {
    };
    PqzAnonVersionUse(kDedicated variant): variant(variant) {}
    PqzAnonVersionUse(kShared variant): variant(variant) {}
    PqzAnonVersionUse(kUnconfirmed variant): variant(variant) {}

    PqzAnonVersionUse(const PqzAnonVersionUse &other): variant(other.variant) {}
    PqzAnonVersionUse(PqzAnonVersionUse &&other): variant(std::move(other.variant)) {}

    PqzAnonVersionUse &operator=(const PqzAnonVersionUse &other) {
        variant = other.variant;
        return *this;
    }

    PqzAnonVersionUse &operator=(PqzAnonVersionUse &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kDedicated, kShared, kUnconfirmed> &get_variant() const {
        return variant;
    }

private:
    std::variant<kDedicated, kShared, kUnconfirmed> variant;

    PqzAnonVersionUse();
};


/**
 * What a spend still owes (PQP-0091): proved again from the kept words, with no deadline.
 */
enum class PqzAnonOwes: int32_t {
    kStepB = 1,
    kLink = 2,
    /**
     * the link, which step B waits for
     */
    kLinkThenStepB = 3
};


/**
 * One kind's three places, `d` = 0, 2, 6: a wrap's address (`0x` + 40 hex), or none.
 */
struct PublicWrapPlaces {
    std::optional<std::string> d0;
    std::optional<std::string> d2;
    std::optional<std::string> d6;
};


/**
 * The two terms the owner confirms before its proof (ZAP-0075): the payee of the whole note and its value.
 */
struct ZetherAnonRagequitTerms {
    /**
     * the label's depositor, `0x` + 64 hex
     */
    std::string depositor;
    std::string value;
};

namespace uniffi {
struct FfiConverterTaxChoice;
} // namespace uniffi

/**
 * How the person pays an invoice that leaves it open.
 */
struct TaxChoice {
    friend uniffi::FfiConverterTaxChoice;
    /**
     * in the tax class of this id
     */
    struct kClass {
        uint8_t id;
    };
    /**
     * as a confidential transfer without tax, which carries no reference
     */
    struct kUntaxed {
    };
    TaxChoice(kClass variant): variant(variant) {}
    TaxChoice(kUntaxed variant): variant(variant) {}

    TaxChoice(const TaxChoice &other): variant(other.variant) {}
    TaxChoice(TaxChoice &&other): variant(std::move(other.variant)) {}

    TaxChoice &operator=(const TaxChoice &other) {
        variant = other.variant;
        return *this;
    }

    TaxChoice &operator=(TaxChoice &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kClass, kUntaxed> &get_variant() const {
        return variant;
    }

private:
    std::variant<kClass, kUntaxed> variant;

    TaxChoice();
};


/**
 * What a payment's memo says it moved: decimal, in shielded units.
 */
struct PqzTaxSentAmounts {
    std::string net;
    std::string tax;
    std::string hidden_fee;
};


/**
 * Whether the platform asks for the user before it gives the item.
 */
enum class Presence: int32_t {
    kNone = 1,
    kRequired = 2
};


/**
 * The confirmation a pool entry's self-relay asks (ZAP-0059): the account that will send it, as the display showed it beside
 * the entry. The account is public, so the chain ties it to the entry.
 */
struct ConfirmPayerLink {
    /**
     * the payer's address
     */
    std::string payer;
};


/**
 * A wrap order as it was signed (`UAWrapOrder`'s named fields).
 */
struct WrapOrderTerms {
    std::string from;
    std::string wrapped_token;
    std::string amount;
    std::string min_minted;
    std::string min_fill;
    std::string fee;
    std::string relayer;
    std::string destination;
    uint8_t flags;
    std::string batch;
    std::string nonce;
    std::string valid_until;
};

namespace uniffi {
struct FfiConverterPqzAnonAuditLink;
} // namespace uniffi

/**
 * A spend's auditor link (PQP-0036). Of the three unread cases none is a zero, and the key was not used in any of them.
 */
struct PqzAnonAuditLink {
    friend uniffi::FfiConverterPqzAnonAuditLink;
    /**
     * the deposit the spend is of. `replacement`: read from another valid proof than the one the link landed with, one the
     * withdrawer made again (PFS-0031); `false` on a `PRECOMPILE` token, whose link needs none
     */
    struct kDeposit {
        uint64_t deposit_no;
        bool replacement;
    };
    /**
     * the spend has no link
     */
    struct kAbsent {
    };
    /**
     * owed, not landed
     */
    struct kPending {
    };
    /**
     * as [`PqzAnonAuditAmount::NotThisKey`]
     */
    struct kNotThisKey {
    };
    /**
     * unread: no node of the list serves the link's transaction. No misconduct: another node may
     */
    struct kHistoryUnavailable {
    };
    /**
     * unread: the evidence is not shown to be the landed transaction's own. No misconduct: another source may serve it
     */
    struct kMismatched {
    };
    /**
     * unread, and a report of misconduct (PFS-0031): the proof the link landed with does not verify over current state, for the
     * very statement that `verifier`, the token's at the link's epoch, signed its verdict over
     */
    struct kLandedProofRefused {
        /**
         * the record's
         */
        std::string proof_hash;
        std::string statement_hash;
        std::string verifier;
        uint32_t pqz_verifier_epoch;
        /**
         * the landing transaction and its block
         */
        std::string tx;
        uint64_t block;
    };
    /**
     * the words are this auditor's and are none a link lands with: on a `PRECOMPILE` token the ciphertext does not open to a deposit
     * number, on an `OFFCHAIN` token the record holds no proof hash (the key was not used)
     */
    struct kRefused {
    };
    PqzAnonAuditLink(kDeposit variant): variant(variant) {}
    PqzAnonAuditLink(kAbsent variant): variant(variant) {}
    PqzAnonAuditLink(kPending variant): variant(variant) {}
    PqzAnonAuditLink(kNotThisKey variant): variant(variant) {}
    PqzAnonAuditLink(kHistoryUnavailable variant): variant(variant) {}
    PqzAnonAuditLink(kMismatched variant): variant(variant) {}
    PqzAnonAuditLink(kLandedProofRefused variant): variant(variant) {}
    PqzAnonAuditLink(kRefused variant): variant(variant) {}

    PqzAnonAuditLink(const PqzAnonAuditLink &other): variant(other.variant) {}
    PqzAnonAuditLink(PqzAnonAuditLink &&other): variant(std::move(other.variant)) {}

    PqzAnonAuditLink &operator=(const PqzAnonAuditLink &other) {
        variant = other.variant;
        return *this;
    }

    PqzAnonAuditLink &operator=(PqzAnonAuditLink &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kDeposit, kAbsent, kPending, kNotThisKey, kHistoryUnavailable, kMismatched, kLandedProofRefused, kRefused> &get_variant() const {
        return variant;
    }

private:
    std::variant<kDeposit, kAbsent, kPending, kNotThisKey, kHistoryUnavailable, kMismatched, kLandedProofRefused, kRefused> variant;

    PqzAnonAuditLink();
};


/**
 * A payee's terms as the person confirms them (ZAP-0075, PQP-0114).
 */
struct AnonPayeeTerms {
    /**
     * the recipient UA
     */
    std::string recipient;
    uint64_t kem_version;
    std::string kem_pk_hash;
    uint32_t k;
    std::string a_k;
};


/**
 * One value of a payment's build read that is no longer what it was.
 */
struct ZetherTaxChange {
    /**
     * `classes`, `min_amt`, `fee_rate_lo`, `fee_floor`, `tax_account`, `auditor`, `second_auditor`, …, or `auditor <ua>`, `key <ua>`, `payment key <ua>`
     */
    std::string item;
    /**
     * `-`: not held before
     */
    std::string was;
    std::string now;
};


enum class Class: int32_t {
    kNamed = 1,
    kDefault = 2,
    kDiscovered = 3
};


/**
 * The payer of a payment from a balance, and its send counter then.
 */
struct ZetherSecondAuditorPayer {
    std::string ua;
    uint64_t send_counter;
};

namespace uniffi {
struct FfiConverterRescueOp;
} // namespace uniffi

/**
 * A rescue vault's admin operation (CTR-GOV-0025): `seq` the vault's shared order, from 1.
 */
struct RescueOp {
    friend uniffi::FfiConverterRescueOp;
    /**
     * `setRescuer(seq, newRescuer)`, `new_rescuer` an address (not 0)
     */
    struct kSetRescuer {
        uint64_t seq;
        std::string new_rescuer;
    };
    /**
     * `rotateAdmin(seq, newAdmin)`, `new_admin` a native UA (not 0)
     */
    struct kRotateAdmin {
        uint64_t seq;
        std::string new_admin;
    };
    RescueOp(kSetRescuer variant): variant(variant) {}
    RescueOp(kRotateAdmin variant): variant(variant) {}

    RescueOp(const RescueOp &other): variant(other.variant) {}
    RescueOp(RescueOp &&other): variant(std::move(other.variant)) {}

    RescueOp &operator=(const RescueOp &other) {
        variant = other.variant;
        return *this;
    }

    RescueOp &operator=(RescueOp &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kSetRescuer, kRotateAdmin> &get_variant() const {
        return variant;
    }

private:
    std::variant<kSetRescuer, kRotateAdmin> variant;

    RescueOp();
};


/**
 * Why a credit has no amount.
 */
enum class PqzUnread: int32_t {
    /**
     * it does not open with this UA's key of the version
     */
    kNotOpened = 1,
    /**
     * this SDK opens no credit of such a token: one with the sealed opening or the shared key
     * ([`super::Confidential::pqz_balance`] refuses it too)
     */
    kNoReader = 2
};


/**
 * Whether the payment carries its reference (`payNo` with its salt) sealed, and to whom.
 */
enum class ZetherTaxSeal: int32_t {
    /**
     * not carried: the buyer hands `payNo` and the salt to the seller
     */
    kHandedOver = 1,
    /**
     * in an envelope to the payee
     */
    kPayee = 2,
    /**
     * in an envelope to the payee and one to its tax account
     */
    kPayeeAndTaxAccount = 3
};

namespace uniffi {
struct FfiConverterNotNow;
} // namespace uniffi

/**
 * Why a place has no public wrap yet (PWR-0015's `not_now`).
 */
struct NotNow {
    friend uniffi::FfiConverterNotNow;
    /**
     * a relay-fee send whose simulation at its gas limit did not succeed (the relay-fee send is not built yet)
     */
    struct kRelayLimit {
    };
    struct kNotYet {
        uint64_t public_from;
    };
    struct kDeprecated {
    };
    struct kKindDisabled {
    };
    NotNow(kRelayLimit variant): variant(variant) {}
    NotNow(kNotYet variant): variant(variant) {}
    NotNow(kDeprecated variant): variant(variant) {}
    NotNow(kKindDisabled variant): variant(variant) {}

    NotNow(const NotNow &other): variant(other.variant) {}
    NotNow(NotNow &&other): variant(std::move(other.variant)) {}

    NotNow &operator=(const NotNow &other) {
        variant = other.variant;
        return *this;
    }

    NotNow &operator=(NotNow &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kRelayLimit, kNotYet, kDeprecated, kKindDisabled> &get_variant() const {
        return variant;
    }

private:
    std::variant<kRelayLimit, kNotYet, kDeprecated, kKindDisabled> variant;

    NotNow();
};


/**
 * A seed as listed: public fields of the container entry, and whether it is unlocked (its MAC checked) in this session.
 */
struct SeedInfo {
    std::string id;
    std::string label;
    uint32_t words;
    std::string origin;
    std::string class_;
    std::vector<std::string> warnings;
    std::string backup;
    bool unlocked;
    /**
     * the index MAC of this entry was checked in this session (spec §6.2)
     */
    bool verified;
};


/**
 * The envelope's terms the user chooses (the lane's nonce is read; a pay's lane is its `payLane(entryRef)`).
 */
struct Envelope {
    /**
     * unix seconds on the chain's clock
     */
    uint64_t valid_until;
    /**
     * the fee mode: bit 0 binds `relayer`, bit 1 binds `fee_recipient` (an unbound one is 0 in what is signed), the fee kind
     * above
     */
    uint32_t mode;
    std::optional<std::string> relayer;
    /**
     * the fee to the relayer in the token's smallest unit, decimal; 0 is a value
     */
    std::string fee;
    std::optional<std::string> fee_recipient;
};


namespace uniffi {
    struct FfiConverterSecretBytes;
} // namespace uniffi

struct SecretBytes {
    friend uniffi::FfiConverterSecretBytes;

    SecretBytes() = delete;

    SecretBytes(SecretBytes &&) = delete;

    SecretBytes &operator=(const SecretBytes &) = delete;
    SecretBytes &operator=(SecretBytes &&) = delete;

    ~SecretBytes();

    private:
    SecretBytes(const SecretBytes &);

    SecretBytes(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};

namespace uniffi {
struct FfiConverterZetherAnonAuditLegAmount;
} // namespace uniffi

/**
 * A leg's amount, as `ZetherAnonAuditAmount` without the legs.
 */
struct ZetherAnonAuditLegAmount {
    friend uniffi::FfiConverterZetherAnonAuditLegAmount;
    /**
     * public on chain
     */
    struct kPublic {
        std::string amount;
    };
    /**
     * the auditor's copy, a genuine 0 too
     */
    struct kValue {
        std::string amount;
    };
    /**
     * the record has no copy for an auditor (never a 0)
     */
    struct kAbsent {
    };
    /**
     * a copy above the device's bound
     */
    struct kAboveBound {
    };
    /**
     * not this auditor's record, or one whose words do not hold together: the reason is not told
     */
    struct kRefused {
    };
    ZetherAnonAuditLegAmount(kPublic variant): variant(variant) {}
    ZetherAnonAuditLegAmount(kValue variant): variant(variant) {}
    ZetherAnonAuditLegAmount(kAbsent variant): variant(variant) {}
    ZetherAnonAuditLegAmount(kAboveBound variant): variant(variant) {}
    ZetherAnonAuditLegAmount(kRefused variant): variant(variant) {}

    ZetherAnonAuditLegAmount(const ZetherAnonAuditLegAmount &other): variant(other.variant) {}
    ZetherAnonAuditLegAmount(ZetherAnonAuditLegAmount &&other): variant(std::move(other.variant)) {}

    ZetherAnonAuditLegAmount &operator=(const ZetherAnonAuditLegAmount &other) {
        variant = other.variant;
        return *this;
    }

    ZetherAnonAuditLegAmount &operator=(ZetherAnonAuditLegAmount &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kPublic, kValue, kAbsent, kAboveBound, kRefused> &get_variant() const {
        return variant;
    }

private:
    std::variant<kPublic, kValue, kAbsent, kAboveBound, kRefused> variant;

    ZetherAnonAuditLegAmount();
};


/**
 * What a payment with a second auditor is.
 */
enum class PqzSecondAuditorForm: int32_t {
    /**
     * from a balance, to one recipient or several
     */
    kTransfer = 1,
    /**
     * from a balance, with tax
     */
    kTaxed = 2,
    /**
     * a hidden payout of the token's pool
     */
    kPoolWithdraw = 3,
    /**
     * a taxed payment from the token's pool
     */
    kPoolTaxed = 4
};


struct KdfParams {
    uint32_t m_kib;
    uint32_t t;
};


/**
 * The sender's auditor choice on a Zether transfer (CTR-ZTH-0042's SDK surface; core-l0 CZT-7, ZP-CZT-2): in JSON `"include"`
 * or `"omit"`. Absent, the token's mode decides: FULL and OPTIONAL include, NONE omits (the bytes of every token before the
 * field). Given, OPTIONAL follows it (`Omit`: the statement's `Y_a = O`, every `C_aud = O`); `Omit` on FULL and `Include` on
 * NONE are `Argument` before any proof. The resolved choice is the review field `auditor`.
 */
enum class ZetherAuditorChoice: int32_t {
    kInclude = 1,
    kOmit = 2
};


namespace uniffi {
    struct FfiConverterPqzAnonLinkReview;
} // namespace uniffi

/**
 * A link found and shown, nothing of it proved (opaque, of this process).
 */
struct PqzAnonLinkReview {
    friend uniffi::FfiConverterPqzAnonLinkReview;

    PqzAnonLinkReview() = delete;

    PqzAnonLinkReview(PqzAnonLinkReview &&) = delete;

    PqzAnonLinkReview &operator=(const PqzAnonLinkReview &) = delete;
    PqzAnonLinkReview &operator=(PqzAnonLinkReview &&) = delete;

    ~PqzAnonLinkReview();
    /**
     * What the item is and what handing it over shows, for the confirmation before the proof.
     */
    std::vector<ReviewField> fields();
    /**
     * The new proof, as an export of one item for `pqz_anon_audit_import`; sent nowhere (blocks the calling thread).
     */
    std::vector<uint8_t> prove_blocking(std::shared_ptr<CancelToken> cancel);

    private:
    PqzAnonLinkReview(const PqzAnonLinkReview &);

    PqzAnonLinkReview(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};


/**
 * One token's balance.
 */
struct TokenBalance {
    std::string address;
    std::string display;
    uint8_t decimals;
    /**
     * the smallest unit, decimal; empty when `unknown` is set
     */
    std::string amount;
    /**
     * set when the balance cannot be read, with its reason (owner 2026-11-23, T26 B2-15: a frozen TON jetton wallet,
     * `frozen`): the amount is unknown, never a false 0
     */
    std::optional<std::string> unknown;
};

namespace uniffi {
struct FfiConverterZetherAuditorOf;
} // namespace uniffi

/**
 * Whose auditor a payment names on a token with an auditor list (ABS-0002, ABS-0012): what the assignments resolve for the
 * sender or for the recipient at the build read, or one auditor of the list by its UA. On a token without a list each is the
 * shared auditor. The multi-recipient form takes `Recipient` when its recipients share one auditor, else
 * `AuditorNotAssigned`: [`super::Confidential::zether_payment_auditors`] says which recipients go together.
 */
struct ZetherAuditorOf {
    friend uniffi::FfiConverterZetherAuditorOf;
    struct kSender {
    };
    struct kRecipient {
    };
    struct kListed {
        std::string ua;
    };
    ZetherAuditorOf(kSender variant): variant(variant) {}
    ZetherAuditorOf(kRecipient variant): variant(variant) {}
    ZetherAuditorOf(kListed variant): variant(variant) {}

    ZetherAuditorOf(const ZetherAuditorOf &other): variant(other.variant) {}
    ZetherAuditorOf(ZetherAuditorOf &&other): variant(std::move(other.variant)) {}

    ZetherAuditorOf &operator=(const ZetherAuditorOf &other) {
        variant = other.variant;
        return *this;
    }

    ZetherAuditorOf &operator=(ZetherAuditorOf &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kSender, kRecipient, kListed> &get_variant() const {
        return variant;
    }

private:
    std::variant<kSender, kRecipient, kListed> variant;

    ZetherAuditorOf();
};


/**
 * What each side of a cooperative exit is shown and confirms (PQP-0114).
 */
struct PqzAnonRagequitTerms {
    /**
     * the deposit's depositor, `0x` + 64 hex: the whole note goes to it
     */
    std::string depositor;
    /**
     * the note's value
     */
    std::string value;
};

namespace uniffi {
struct FfiConverterNotPossible;
} // namespace uniffi

/**
 * Why a place has no public wrap (PWR-0015's `not_possible`). No reason is cached: a release, a chain upgrade or the
 * underlying's later `decimals()` may cure it.
 */
struct NotPossible {
    friend uniffi::FfiConverterNotPossible;
    struct kDecimals {
    };
    struct kNoRelease {
    };
    struct kNoHook {
    };
    struct kNoPrecompile {
    };
    struct kNoPool {
    };
    struct kNoKeyKind {
    };
    struct kNotPqzl {
    };
    /**
     * a refusal of the underlying by the release, by its error's name
     */
    struct kUnderlyingRefused {
        std::string error;
    };
    NotPossible(kDecimals variant): variant(variant) {}
    NotPossible(kNoRelease variant): variant(variant) {}
    NotPossible(kNoHook variant): variant(variant) {}
    NotPossible(kNoPrecompile variant): variant(variant) {}
    NotPossible(kNoPool variant): variant(variant) {}
    NotPossible(kNoKeyKind variant): variant(variant) {}
    NotPossible(kNotPqzl variant): variant(variant) {}
    NotPossible(kUnderlyingRefused variant): variant(variant) {}

    NotPossible(const NotPossible &other): variant(other.variant) {}
    NotPossible(NotPossible &&other): variant(std::move(other.variant)) {}

    NotPossible &operator=(const NotPossible &other) {
        variant = other.variant;
        return *this;
    }

    NotPossible &operator=(NotPossible &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kDecimals, kNoRelease, kNoHook, kNoPrecompile, kNoPool, kNoKeyKind, kNotPqzl, kUnderlyingRefused> &get_variant() const {
        return variant;
    }

private:
    std::variant<kDecimals, kNoRelease, kNoHook, kNoPrecompile, kNoPool, kNoKeyKind, kNotPqzl, kUnderlyingRefused> variant;

    NotPossible();
};

namespace uniffi {
struct FfiConverterAnonPayee;
} // namespace uniffi

/**
 * Whom a deposit pays.
 */
struct AnonPayee {
    friend uniffi::FfiConverterAnonPayee;
    /**
     * a payment request got off chain: ZAP-0055's or PQP-0092's named fields as JSON text
     */
    struct kRequest {
        std::string request;
    };
    /**
     * the latest request the UA published for the token (ZAP-0056 "Paying by UA alone", PQP-0090), `0x` + 64 hex
     */
    struct kPublished {
        std::string ua;
    };
    AnonPayee(kRequest variant): variant(variant) {}
    AnonPayee(kPublished variant): variant(variant) {}

    AnonPayee(const AnonPayee &other): variant(other.variant) {}
    AnonPayee(AnonPayee &&other): variant(std::move(other.variant)) {}

    AnonPayee &operator=(const AnonPayee &other) {
        variant = other.variant;
        return *this;
    }

    AnonPayee &operator=(AnonPayee &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kRequest, kPublished> &get_variant() const {
        return variant;
    }

private:
    std::variant<kRequest, kPublished> variant;

    AnonPayee();
};


/**
 * An invoice's reference: `pay_no` committed to with `salt`, both `0x` + 64 hex.
 */
struct InvoiceReference {
    std::string salt;
    std::string pay_no;
};


/**
 * A tax class of a token with its words in force (PTX-0003), as a wallet shows it: rates in ppm, amounts in shielded units.
 */
struct TaxClassView {
    uint8_t id;
    bool retired;
    /**
     * the mode the issuer set (1 T1 an exact rate, 2 T2 within two rates, 3 T3 above an amount); `None`: words handed
     * alone
     */
    std::optional<uint8_t> mode;
    uint32_t rate_min_ppm;
    uint64_t floor;
    uint32_t rate_max_ppm;
    uint64_t cap;
};


/**
 * The payer of a payment from a balance, and its send counter then.
 */
struct PqzSecondAuditorPayer {
    std::string ua;
    uint64_t send_counter;
};


namespace uniffi {
    struct FfiConverterSeedBackup;
} // namespace uniffi

/**
 * The words of a seed made here: revealed once, a three-word check, then forgotten (`scaas-ua`'s `SeedBackup`, CLI-SGN-0011).
 */
struct SeedBackup {
    friend uniffi::FfiConverterSeedBackup;

    SeedBackup() = delete;

    SeedBackup(SeedBackup &&) = delete;

    SeedBackup &operator=(const SeedBackup &) = delete;
    SeedBackup &operator=(SeedBackup &&) = delete;

    ~SeedBackup();
    /**
     * Three positions to ask (1-based).
     */
    std::vector<uint32_t> challenge();
    /**
     * The words, once (`Argument` after), as a secret read through the copy call.
     */
    std::shared_ptr<SecretBytes> reveal();
    /**
     * The user's three words (a secret) against the challenge.
     */
    bool verify(const std::shared_ptr<SecretBytes> &answers);

    private:
    SeedBackup(const SeedBackup &);

    SeedBackup(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};


/**
 * The second marker of `remove`, for a seed whose backup is `pending`.
 */
struct ConfirmRemoveUnbacked {
};


/**
 * What the owner hands to the depositor: the public ragequit fields it proved over, and the proof.
 */
struct ZetherAnonRagequitHandoff {
    std::string label;
    uint64_t leaf_index;
    uint64_t amount;
    std::string nullifier;
    uint64_t valid_until_block;
    /**
     * `0x` + hex
     */
    std::string proof;
};


/**
 * A relayer's fee paid inside the payment, its amount hidden from everyone but the relayer (and the auditor): decimal shielded
 * units. An amount of 0 is no fee, and the payment carries none.
 */
struct ZetherHiddenFee {
    std::string payee;
    std::string amount;
};


/**
 * What one relayer takes a withdraw for, each fee fixed by the first spend.
 */
struct PqzAnonRelayer {
    /**
     * `0x` + 40 hex
     */
    std::string relayer;
    /**
     * `0x` + 64 hex
     */
    std::string fee_recipient;
    std::string fee;
    /**
     * step B's; none: the payout has none
     */
    std::optional<std::string> fee_b;
    /**
     * the auditor link's; none: the token has none
     */
    std::optional<std::string> fee_l;
};


namespace uniffi {
    struct FfiConverterPrepared;
} // namespace uniffi

/**
 * A prepared operation (spec §13.1): opaque, kept in the SDK's table; it holds no secret and nothing signed.
 */
struct Prepared {
    friend uniffi::FfiConverterPrepared;

    Prepared() = delete;

    Prepared(Prepared &&) = delete;

    Prepared &operator=(const Prepared &) = delete;
    Prepared &operator=(Prepared &&) = delete;

    ~Prepared();
    std::string chain();
    /**
     * The contract function: `mtxPay`, `mtxCancelNonce`, …
     */
    std::string entry();
    /**
     * The operation's `validUntil` (`u64::MAX`: none).
     */
    uint64_t expires_at();
    /**
     * The typed digest, the node's in-flight key too.
     */
    std::string id();
    /**
     * An undecoded call under `AllowOpaqueCall` (§13.2).
     */
    bool opaque();
    std::vector<ReviewField> review();
    KeyRef signer();

    private:
    Prepared(const Prepared &);

    Prepared(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};


/**
 * A `registerWebAuthn` key, named.
 */
struct WebAuthnArgs {
    std::string x;
    std::string y;
    std::string rp_id_hash;
};


/**
 * An L1 data fee model (plan T38).
 */
enum class L1Fee: int32_t {
    /**
     * OP Stack: `GasPriceOracle.getL1Fee(bytes)` (`0x4200…000F`) over the unsigned transaction, read at the quote's block
     */
    kOpStack = 1,
    /**
     * the L1 cost charged as gas (Arbitrum, the chain profile's `in-estimate`): a table-quoted transaction's gas limit adds
     * `NodeInterface.gasEstimateL1Component` (`0x…C8`) over its calldata, with the margin; an estimate holds it already
     */
    kInEstimate = 2,
    /**
     * the L1 cost carried by the priority fee (Linea, the chain profile's `linea`): the fees are `linea_estimateGas`'s over the
     * transaction, never below the chain's own, and a decrypting operation's quote is priced from the newest block's header
     */
    kLinea = 3
};


struct Caps {
    std::optional<std::string> max_fee_per_gas;
    std::optional<uint64_t> max_gas;
    std::optional<std::string> max_cost;
};


/**
 * A note's state (PQP-0117), each shown under its name.
 */
enum class PqzAnonNoteState: int32_t {
    /**
     * live, its label's exit open
     */
    kSpendable = 1,
    /**
     * under `NAMED_ASP`, live and at risk: a verified older root's list includes its label, a newer one omits it or is not held;
     * spend before newer posts push that root out
     */
    kSpendableOlderRoot = 2,
    /**
     * what a full view handle shows of a note the spend handle would show spendable
     */
    kWatched = 3,
    /**
     * what an incoming view handle shows of a received note: this handle does not report the spend status, so never a balance
     */
    kReceived = 4,
    /**
     * its deposit is in the sink: no leaf yet
     */
    kPending = 5,
    /**
     * its label excluded, or under `NAMED_ASP` in no list of the window, every one held
     */
    kExcluded = 6,
    /**
     * under `NAMED_ASP`, no held list has its label and some window root's list is not held
     */
    kNoVerifiedWitness = 7,
    /**
     * under `CREATOR`, received: revocable by the named depositor until it has left the pool
     */
    kRevocable = 8,
    /**
     * another owner's: an own deposit for them, or a change passed to them
     */
    kOutgoing = 9,
    /**
     * a word its line needs was not in this read, or does not read: no balance until it does
     */
    kWaiting = 10,
    /**
     * under `CREATOR`, a delivered note whose opening has `β = 0`
     */
    kUnpassed = 11,
    /**
     * a ragequit ended the line; a spend made before it still owes a step
     */
    kEnded = 12
};


/**
 * What happened to a received note of a PQZ pool.
 */
enum class PqzAnonNoteChange: int32_t {
    /**
     * a delivery opened to a note of this account
     */
    kReceived = 1,
    /**
     * its line ended by a ragequit: the depositor's (`CREATOR`), or the cooperative exit
     */
    kRevoked = 2,
    /**
     * its label left the association set, or every held list of the window
     */
    kExcluded = 3
};

namespace uniffi {
struct FfiConverterZetherReceivedFrom;
} // namespace uniffi

/**
 * Where a received Zether credit came from.
 */
struct ZetherReceivedFrom {
    friend uniffi::FfiConverterZetherReceivedFrom;
    /**
     * a shield or wrap-shield, from the public balance or the underlying of `payer`; no key was used for it
     */
    struct kShield {
        std::string payer;
        uint64_t block;
    };
    /**
     * a transfer: the sender and its counter, and the leg of it that is this account's; `tax_class` 0: not taxed
     */
    struct kTransfer {
        std::string entry_ref;
        std::string from_ua;
        uint64_t send_counter;
        uint32_t leg;
        uint8_t tax_class;
    };
    /**
     * a payout of the pool, by its spend's nullifier: `kind` 1 of a public amount, 3 of a hidden one, 4 a taxed payment, whose
     * class is `tax_class`; 5 and 6 those two with a second auditor
     */
    struct kPool {
        std::string nullifier;
        uint8_t kind;
        uint8_t tax_class;
    };
    /**
     * the account's own deposit back to it
     */
    struct kRagequit {
        std::string nullifier;
        uint32_t deposit_index;
        std::string label;
    };
    /**
     * the word names a transfer and a spend (`both`), or neither: told, never guessed
     */
    struct kUnresolved {
        std::string word;
        bool both;
    };
    /**
     * its words do not hold together, or its amount does not open with this account's key
     */
    struct kUnopened {
    };
    ZetherReceivedFrom(kShield variant): variant(variant) {}
    ZetherReceivedFrom(kTransfer variant): variant(variant) {}
    ZetherReceivedFrom(kPool variant): variant(variant) {}
    ZetherReceivedFrom(kRagequit variant): variant(variant) {}
    ZetherReceivedFrom(kUnresolved variant): variant(variant) {}
    ZetherReceivedFrom(kUnopened variant): variant(variant) {}

    ZetherReceivedFrom(const ZetherReceivedFrom &other): variant(other.variant) {}
    ZetherReceivedFrom(ZetherReceivedFrom &&other): variant(std::move(other.variant)) {}

    ZetherReceivedFrom &operator=(const ZetherReceivedFrom &other) {
        variant = other.variant;
        return *this;
    }

    ZetherReceivedFrom &operator=(ZetherReceivedFrom &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kShield, kTransfer, kPool, kRagequit, kUnresolved, kUnopened> &get_variant() const {
        return variant;
    }

private:
    std::variant<kShield, kTransfer, kPool, kRagequit, kUnresolved, kUnopened> variant;

    ZetherReceivedFrom();
};


/**
 * Which call a plan is of.
 */
enum class AnonReceiveCall: int32_t {
    kPublishKem = 1,
    kRequest = 2,
    kPublishRequest = 3
};


/**
 * A token and an amount of a liquidity order's plan.
 */
struct LiquidityToken {
    std::string token;
    std::string amount;
};


/**
 * What happened to a received note of a Zether pool.
 */
enum class ZetherAnonNoteChange: int32_t {
    /**
     * a delivery opened to a note of this account
     */
    kReceived = 1,
    /**
     * its line ended by a ragequit: the depositor's (`CREATOR`), or the cooperative exit
     */
    kRevoked = 2,
    /**
     * its label left the association set, or every held list of the window
     */
    kExcluded = 3
};


/**
 * What is known of an operation in flight (spec §13.5): none of it ends the operation.
 */
enum class InFlight: int32_t {
    /**
     * signed and written, not sent yet
     */
    kSigned = 1,
    /**
     * a gateway queued it
     */
    kQueued = 2,
    /**
     * every gateway it went to refused it or could not be reached (one node's `dead` covers its own sends only)
     */
    kGivenUpByEveryNode = 3,
    /**
     * the self-relay transaction was accepted by an endpoint
     */
    kSent = 4,
    /**
     * no endpoint accepted the self-relay transaction (`BroadcastRejected`, an outcome, never final)
     */
    kBroadcastRejected = 5,
    /**
     * the self-relay transaction is in a block, not final, or final and successful while the event is not read yet
     */
    kTxIncluded = 6,
    /**
     * the self-relay transaction is final and failed: the signed operation may still land by another relayer
     */
    kTxFinalFailed = 7,
    /**
     * the self-relay transaction was replaced
     */
    kTxReplaced = 8,
    /**
     * the signed operation's simulation from the payer reverted, failed or needed more gas than the confirmed quote: not sent
     * by this SDK (owner 2026-11-19, ruling A). It is signed and may still land by another relayer until its nonce is spent or
     * `validUntil` passes; `resend` tries again, a cancel of the lane's nonce ends it.
     */
    kSimRefused = 9,
    /**
     * imported with a profile (user-profiles spec §10.1, CLI-UPR-0018): its stored state only, never read on the chain or sent
     * until the user's word, `Op::follow_imported`
     */
    kImported = 10,
    /**
     * an `OFFCHAIN` PQZ debit signed and written ahead whose verdict is not attached (refused or unreachable, or the payer's
     * transaction refused at the attach: `Op::refusal` names why; core-l0 G-1): nothing has left the SDK; `resume` or
     * `resend` asks again, `Op::drop_unsent` ends it
     */
    kVerdictPending = 11,
    /**
     * an `OFFCHAIN` PQZ operation whose verdict request carries its own signature (the review's `commitment` `at-request`), written
     * ahead before that request left, no verdict attached yet: a verifier or a reader of a store may land it, so nothing drops it and
     * it holds its nonce until a chain fact; `resume` or `resend` asks on
     */
    kVerdictCommitted = 12
};


/**
 * A note's state (ZAP-0078 "Note states", the scanning row of ZAP-0077), each shown under its name.
 */
enum class ZetherAnonNoteState: int32_t {
    /**
     * live, its label's exit open
     */
    kSpendable = 1,
    /**
     * under `NAMED_ASP`, live and at risk: a verified older root's list includes its label, a newer one omits it or is not
     * held; spend before newer posts push that root out (ZAP-0026)
     */
    kSpendableOlderRoot = 2,
    /**
     * what a full view handle shows of a note the spend handle would show spendable
     */
    kWatched = 3,
    /**
     * what an incoming view handle shows of a received note: it does not report the spend status, so never a balance
     */
    kReceived = 4,
    /**
     * its label excluded (`CHAIN_DERIVED`), or in no list of the window, every one held (`NAMED_ASP`): the exit is the ragequit (ZAP-0026)
     */
    kExcluded = 5,
    /**
     * under `NAMED_ASP`, no held list rebuilds a root of the ring for its label (ZAP-0026; Task 8's lists)
     */
    kNoVerifiedWitness = 6,
    /**
     * under `CREATOR`, received: revocable by the label's depositor until withdrawn (ZAP-0033)
     */
    kRevocable = 7,
    /**
     * received under `LINEAGE`, its label excluded (ZAP-0046) or the tree full (ZAP-0069): the ragequit pays the
     * depositor's line, the cooperative exit
     */
    kLockedForAnotherOwner = 8,
    /**
     * a deposit for another owner (ZAP-0053 "An outgoing deposit")
     */
    kOutgoing = 9,
    /**
     * a group UA's deposit this seed neither rebuilds nor holds a record of: never counted (ZAP-0053)
     */
    kUnattributed = 10,
    /**
     * own or outgoing, undetermined: the handle lacks the value for the leaf comparison (ZAP-0053)
     */
    kUndetermined = 11,
    /**
     * under `CREATOR`, the successor of a spend whose change took another seed's `ρ′_free` (ZAP-0053 (2))
     */
    kNotFollowed = 12,
    /**
     * its nullifier not yet compared with every spend record from its floor, or the change of the line's last spend not
     * yet settled (ZAP-0078's Change of 2026-12-22; L3 Task 22's `waiting`), or the record of its spend does not read (the
     * Change of 2026-12-27: one name for each); no live value is shown
     */
    kWaiting = 13,
    /**
     * under `CREATOR`, a delivered note whose leaf carries `passed = 0` (ZAP-0033)
     */
    kUnpassed = 14
};


/**
 * A second auditor the payer names on one payment (SAU-0070): it reads the amount of that payment beside the token's own auditor,
 * and its UA is public on the payment for good.
 */
struct ZetherSecondAuditor {
    std::string ua;
    /**
     * the commitment to the payment's reference (`metaPayId`, `0x` + 64 hex), public on the chain; `None`: 0, no reference
     */
    std::optional<std::string> pay_id = std::nullopt;
    /**
     * the word of the review ([`ZetherSecondReview`]) the person confirmed. A review takes none; a payment without it is
     * `ConfirmationMissing`
     */
    std::optional<std::string> confirm = std::nullopt;
};


/**
 * A row's per-item part (owner 2026-11-19, I1), on a base or a verify row: `gas` (whole gas, the measured slope rounded
 * up) for each counted `item` of the operation, one of `GAS_ITEMS` (`legs`, `accounts`, `entries`, `members`,
 * `env_items`, `orders`). The row's own `gas` is its figure at a count of 0 (the line's intercept; the file states
 * `"base_count": 0`), so the quote adds `gas × count` with no offset.
 */
struct GasPerItem {
    std::string item;
    uint64_t gas;
    /**
     * the regular part of `gas` (EIP-8037), on a base row with a `regular` figure only
     */
    std::optional<uint64_t> regular;
    /**
     * the largest count the row was measured at (`gas/generate.py`); a count above it is `GasCountUnknown`, never a line
     * extrapolated past its points (merged-tree review M18, 2026-11-20); `None`: a row that names none (the chain's own)
     */
    std::optional<uint64_t> measured_max;
};


/**
 * A deposit's delivery, as the entry carries it.
 */
struct PqzAnonDelivery {
    uint8_t kem_scheme;
    std::string kem_ct;
    std::string sealed_note;
    std::string creator_memo;
};


enum class EndpointList: int32_t {
    kRpc = 1,
    kGateways = 2,
    kVerifiers = 3
};


/**
 * Who a verified role lets do what, as its display states it.
 */
enum class ZetherAnonCustodian: int32_t {
    /**
     * the attested member alone, with its own seed
     */
    kMember = 1,
    /**
     * the payee of the deposit
     */
    kPayee = 2,
    /**
     * the `msig`, by its threshold
     */
    kGroup = 3,
    /**
     * no one yet: the record is no deposit
     */
    kNobody = 4
};


/**
 * Where a public-amount withdraw pays.
 */
enum class ZetherAnonLeg: int32_t {
    /**
     * public units to the recipient's public balance
     */
    kPublic = 1,
    /**
     * a credit of the recipient's Zether account
     */
    kZether = 2
};


/**
 * A base row's per-byte part (owner 2026-11-19, ruling B): `gas` (whole gas, rounded up) for each byte of the operation's
 * variable-length `input`: `meta.body` (a pay entry's `PayMeta` body, as encoded), `data` (`mtxExecute`'s call data) or
 * `calldata` (the transaction row's, entry `transaction` kind `evm`: the price of a byte of the transaction's calldata) or
 * `args.env` (an app call's bytes argument `env`, which the entry keeps in state: `GAS_KEPT_INPUTS`).
 */
struct GasPerByte {
    std::string input;
    uint64_t gas;
    /**
     * the regular part of `gas` (EIP-8037), on a row with a `regular` figure only: the rest is the state gas of a byte the
     * entry keeps; `None`: `gas` counted whole on the regular side
     */
    std::optional<uint64_t> regular;
    /**
     * the largest length the row was measured at; a longer input is `GasCountUnknown`; `None`: a part that names none
     */
    std::optional<uint64_t> measured_max;
};


/**
 * Which account of a taxed payment a credit is for.
 */
enum class PqzTaxRole: int32_t {
    /**
     * the net
     */
    kPayee = 1,
    /**
     * the tax
     */
    kTaxAccount = 2,
    /**
     * the hidden fee
     */
    kFeePayee = 3
};


/**
 * What an entry is.
 */
enum class ZetherAuditEntry: int32_t {
    /**
     * a transfer in the single format
     */
    kSingle = 1,
    /**
     * a transfer in the format of several recipients, decoys among them
     */
    kMulti = 2,
    /**
     * a payment with tax
     */
    kTaxed = 3
};


/**
 * The notice of payment by UA beside a late dedication (ARCH-POS-0031 "Payment by UA after a late dedication").
 */
struct AnonPaymentNotice {
    /**
     * the version of the token's latest published request, the one payers by UA use; none: no request is published and
     * payment by UA is unavailable
     */
    std::optional<uint64_t> published;
    /**
     * a signed request that did not land yet: anyone may land it
     */
    bool pending;
};

namespace uniffi {
struct FfiConverterFinality;
} // namespace uniffi

/**
 * The block of every decisive and decryption read (§9.4 requirement 3).
 */
struct Finality {
    friend uniffi::FfiConverterFinality;
    struct kFinalized {
    };
    struct kDepth {
        uint64_t v1;
    };
    Finality(kFinalized variant): variant(variant) {}
    Finality(kDepth variant): variant(variant) {}

    Finality(const Finality &other): variant(other.variant) {}
    Finality(Finality &&other): variant(std::move(other.variant)) {}

    Finality &operator=(const Finality &other) {
        variant = other.variant;
        return *this;
    }

    Finality &operator=(Finality &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kFinalized, kDepth> &get_variant() const {
        return variant;
    }

private:
    std::variant<kFinalized, kDepth> variant;

    Finality();
};


/**
 * `ZetherPoolCustody` and the member's signature (ZAP-0053): off-chain evidence of who built a record.
 */
struct ZetherAnonCustodyAttestation {
    std::string msig;
    std::string member;
    uint8_t role;
    std::string record_digest;
    std::string signature;
};


/**
 * The second auditor a payment names, as its receiver reads it out of the record. A receiver compares it with the one it agreed on, before
 * it delivers: another one, or none, is told apart here alone.
 */
struct PqzSecondAuditorOf {
    std::string ua;
    /**
     * the token's own auditor has its copy too
     */
    bool state_copy;
    /**
     * the payment's reference, 32 bytes; 0: the payer gave none
     */
    std::string pay_id;
};


/**
 * A store of a signer's requests and results (VS-0036, PQP-0143 point 2). It has no field for a credential: the one built adapter takes
 * none, and a place that carries one is `Argument` at `Sdk::open`.
 */
struct PqzStoreConfig {
    /**
     * its name among the signer's stores: a row keeps it, so it stays
     */
    std::string name;
    /**
     * `dir`: rows as files in a directory that processes of this machine share
     */
    std::string adapter;
    /**
     * `dir`: the directory's absolute path
     */
    std::string place;
};


/**
 * A view key's tier (PQP-0126).
 */
enum class PqzAnonTier: int32_t {
    /**
     * every note and spend, watched
     */
    kFull = 1,
    /**
     * the received notes alone, every version's or one version's
     */
    kIncoming = 2
};


/**
 * Where a reviewed value comes from (spec §13.1).
 */
enum class Source: int32_t {
    /**
     * a field of the signed struct (or committed to by it, as a pay's `PayMeta`), decoded
     */
    kSigned = 1,
    /**
     * what the request named and the signed struct holds only in encrypted form (a confidential amount, recipient)
     */
    kRequest = 2,
    /**
     * what the SDK chose or read: the contract, every token or market touched with its mark
     */
    kDerived = 3
};


/**
 * A second auditor the payer names on one payment (SAU-0070): it reads that payment beside the token's own auditor, and its UA is
 * public on the payment for good.
 */
struct PqzSecondAuditor {
    std::string ua;
    /**
     * the commitment to the payment's reference (`metaPayId`, `0x` + 64 hex), public on the chain; `None`: 0, no reference. A taxed
     * payment takes none here: its own reference is the one
     */
    std::optional<std::string> pay_id = std::nullopt;
    /**
     * the word of the review ([`PqzSecondReview`]) the person confirmed. A review takes none; a payment without it is
     * `ConfirmationMissing`
     */
    std::optional<std::string> confirm = std::nullopt;
};

namespace uniffi {
struct FfiConverterPqzAnonNoteId;
} // namespace uniffi

/**
 * A note's identity in its pool (PQP-0112): its deposit's number, or a change's leaf index.
 */
struct PqzAnonNoteId {
    friend uniffi::FfiConverterPqzAnonNoteId;
    struct kDeposit {
        uint64_t deposit_no;
    };
    struct kLeaf {
        uint32_t index;
    };
    PqzAnonNoteId(kDeposit variant): variant(variant) {}
    PqzAnonNoteId(kLeaf variant): variant(variant) {}

    PqzAnonNoteId(const PqzAnonNoteId &other): variant(other.variant) {}
    PqzAnonNoteId(PqzAnonNoteId &&other): variant(std::move(other.variant)) {}

    PqzAnonNoteId &operator=(const PqzAnonNoteId &other) {
        variant = other.variant;
        return *this;
    }

    PqzAnonNoteId &operator=(PqzAnonNoteId &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kDeposit, kLeaf> &get_variant() const {
        return variant;
    }

private:
    std::variant<kDeposit, kLeaf> variant;

    PqzAnonNoteId();
};

namespace uniffi {
struct FfiConverterZetherAuditLine;
} // namespace uniffi

/**
 * The line of the token's auditors an entry was made to.
 */
struct ZetherAuditLine {
    friend uniffi::FfiConverterZetherAuditLine;
    /**
     * the token's shared auditor of this epoch
     */
    struct kShared {
        uint64_t epoch;
    };
    /**
     * an entry of the token's auditor list
     */
    struct kListed {
    };
    ZetherAuditLine(kShared variant): variant(variant) {}
    ZetherAuditLine(kListed variant): variant(variant) {}

    ZetherAuditLine(const ZetherAuditLine &other): variant(other.variant) {}
    ZetherAuditLine(ZetherAuditLine &&other): variant(std::move(other.variant)) {}

    ZetherAuditLine &operator=(const ZetherAuditLine &other) {
        variant = other.variant;
        return *this;
    }

    ZetherAuditLine &operator=(ZetherAuditLine &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kShared, kListed> &get_variant() const {
        return variant;
    }

private:
    std::variant<kShared, kListed> variant;

    ZetherAuditLine();
};


/**
 * The payment a payee fee co-signs (the contract's shape: fee none, relayer bound).
 */
struct Payment {
    std::string from;
    std::string to;
    std::string value;
    uint64_t valid_until;
    std::string relayer;
};


/**
 * A gateway a relayer-bound pool entry may go through, as it announces itself now.
 */
struct ZetherAnonRelayer {
    /**
     * its index in the chain profile's list
     */
    uint32_t gateway;
    /**
     * the native id it is paid at (`0x` + 64 hex; zero: it takes no fee)
     */
    std::string relayer;
    std::string fee;
};


/**
 * The holder's acceptance of the exposure of its key of one token, `token` on the chain `chain_uid`, given with each request that
 * decrypts under that key: a token of its own key without the opening. That token's verifier can recover the key, and whoever holds it
 * reads every amount of the holder in that token. The caller's statement that the holder was shown this and agreed; the SDK keeps none,
 * takes none of another token or chain, and makes none for the holder.
 */
struct AcceptPqzTokenKeyExposure {
    /**
     * `0x` + 64 hex
     */
    std::string chain_uid;
    /**
     * `0x` + 40 hex
     */
    std::string token;
};


/**
 * A reviewed position reader of a position manager (a liquidity order that receives a position names one).
 */
struct PositionReader {
    std::string manager;
    std::string reader;
};


/**
 * A warning shown before value moves into a wrap; none refuses.
 */
enum class PublicWrapWarning: int32_t {
    /**
     * the wrap's release is deprecated: it keeps its address, and only a new factory generation makes another
     */
    kReleaseDeprecated = 1,
    /**
     * the wrap's leg is not `10^(D − d)` for the underlying's `decimals()` now: never shown as "the `d` wrap" of it
     */
    kRateMismatch = 2
};


/**
 * One value of a payment's build read that is no longer what it was.
 */
struct PqzTaxChange {
    /**
     * `classes`, `min_amt`, `fee_rate_lo`, `fee_floor`, `tax_account`, `auditor`, …, or `key <ua>`, `payment key <ua>`
     */
    std::string item;
    /**
     * `-`: not held before
     */
    std::string was;
    std::string now;
};


namespace uniffi {
    struct FfiConverterPqzAnonTaxReview;
} // namespace uniffi

/**
 * A taxed payment prepared and shown, nothing of it proved (opaque, of this process). It serves one [`Confidential::pqz_anon_tax_pay`].
 */
struct PqzAnonTaxReview {
    friend uniffi::FfiConverterPqzAnonTaxReview;

    PqzAnonTaxReview() = delete;

    PqzAnonTaxReview(PqzAnonTaxReview &&) = delete;

    PqzAnonTaxReview &operator=(const PqzAnonTaxReview &) = delete;
    PqzAnonTaxReview &operator=(PqzAnonTaxReview &&) = delete;

    ~PqzAnonTaxReview();
    /**
     * Every value of the operation, its warnings among them (`warning.…`), for the one confirmation.
     */
    std::vector<ReviewField> fields();
    /**
     * Whether the payment shows, or may show, which deposit paid: that is confirmed on its own.
     */
    bool one_deposit();

    private:
    PqzAnonTaxReview(const PqzAnonTaxReview &);

    PqzAnonTaxReview(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};

namespace uniffi {
struct FfiConverterZetherAnonAmount;
} // namespace uniffi

/**
 * A pool amount as `ua-rs` recovered it (ZAP-0078 "Display states"): known, `unknown` (the handle lacks it), `above
 * bound` (a discrete log above the device's bound) or `unverified` (a `wMemo` amount on a line of unknown value, or a part of a taxed
 * payment's total, [`ZetherAnonTaxDetail`]).
 */
struct ZetherAnonAmount {
    friend uniffi::FfiConverterZetherAnonAmount;
    struct kValue {
        std::string amount;
    };
    struct kUnknown {
    };
    struct kAboveBound {
    };
    struct kUnverified {
        std::string amount;
    };
    ZetherAnonAmount(kValue variant): variant(variant) {}
    ZetherAnonAmount(kUnknown variant): variant(variant) {}
    ZetherAnonAmount(kAboveBound variant): variant(variant) {}
    ZetherAnonAmount(kUnverified variant): variant(variant) {}

    ZetherAnonAmount(const ZetherAnonAmount &other): variant(other.variant) {}
    ZetherAnonAmount(ZetherAnonAmount &&other): variant(std::move(other.variant)) {}

    ZetherAnonAmount &operator=(const ZetherAnonAmount &other) {
        variant = other.variant;
        return *this;
    }

    ZetherAnonAmount &operator=(ZetherAnonAmount &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kValue, kUnknown, kAboveBound, kUnverified> &get_variant() const {
        return variant;
    }

private:
    std::variant<kValue, kUnknown, kAboveBound, kUnverified> variant;

    ZetherAnonAmount();
};

namespace uniffi {
struct FfiConverterPqzAnonOwedBy;
} // namespace uniffi

/**
 * Who sends what a spend owes.
 */
struct PqzAnonOwedBy {
    friend uniffi::FfiConverterPqzAnonOwedBy;
    /**
     * the next relayer of the list that takes it at its fixed fee and holds no job of it
     */
    struct kRelayer {
    };
    /**
     * no relayer: whoever has its bytes may send it, from the recipient's own account or one the person names. `linked`: the person
     * was shown what that account's transaction links and chose it; the account is confirmed again at `submit_linked`.
     * `fee_recipient`: whom the fee fixed by the first spend pays, `0x` + 64 hex as confirmed; the proof binds it. None: that fee is 0,
     * else `Argument`
     */
    struct kAnyone {
        bool linked;
        std::optional<std::string> fee_recipient;
    };
    /**
     * an account the person names, bound as its relayer. `linked`, `fee_recipient`: as above
     */
    struct kOwn {
        std::string account;
        bool linked;
        std::optional<std::string> fee_recipient;
    };
    PqzAnonOwedBy(kRelayer variant): variant(variant) {}
    PqzAnonOwedBy(kAnyone variant): variant(variant) {}
    PqzAnonOwedBy(kOwn variant): variant(variant) {}

    PqzAnonOwedBy(const PqzAnonOwedBy &other): variant(other.variant) {}
    PqzAnonOwedBy(PqzAnonOwedBy &&other): variant(std::move(other.variant)) {}

    PqzAnonOwedBy &operator=(const PqzAnonOwedBy &other) {
        variant = other.variant;
        return *this;
    }

    PqzAnonOwedBy &operator=(PqzAnonOwedBy &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kRelayer, kAnyone, kOwn> &get_variant() const {
        return variant;
    }

private:
    std::variant<kRelayer, kAnyone, kOwn> variant;

    PqzAnonOwedBy();
};

namespace uniffi {
struct FfiConverterCredentialKind;
} // namespace uniffi

struct CredentialKind {
    friend uniffi::FfiConverterCredentialKind;
    struct kBearer {
    };
    struct kHmac {
    };
    struct kHeader {
        std::string v1;
    };
    CredentialKind(kBearer variant): variant(variant) {}
    CredentialKind(kHmac variant): variant(variant) {}
    CredentialKind(kHeader variant): variant(variant) {}

    CredentialKind(const CredentialKind &other): variant(other.variant) {}
    CredentialKind(CredentialKind &&other): variant(std::move(other.variant)) {}

    CredentialKind &operator=(const CredentialKind &other) {
        variant = other.variant;
        return *this;
    }

    CredentialKind &operator=(CredentialKind &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kBearer, kHmac, kHeader> &get_variant() const {
        return variant;
    }

private:
    std::variant<kBearer, kHmac, kHeader> variant;

    CredentialKind();
};


/**
 * One slot of an `msig` as the registry holds it now.
 */
struct MsigSlotState {
    uint16_t kind;
    std::string id;
    uint16_t weight;
    bool enabled;
    /**
     * accepted (CTR-UA-0037; never cleared, whether enabled or not)
     */
    bool accepted;
    /**
     * `memberSigHashOf(ua, i)` (`0x` + 64 hex; zero for a slot not accepted): what a copy to another registry checks
     */
    std::string sig_hash;
};


/**
 * The transactions of a hidden deposit the user's own account sends.
 */
enum class PqzAnonOwnSteps: int32_t {
    kOne = 1,
    kTwo = 2,
    kBoth = 3
};


/**
 * A signer the submitter will ask, with the limits its operator gave (VS-0004).
 */
struct PqzAnonAskedSigner {
    /**
     * `0x` + 64 hex
     */
    std::string ua;
    uint64_t request_max_secs;
    uint64_t valid_max_secs;
};


/**
 * One leg of an op 7: a registered PQZ holder and its amount (`"0"`: a decoy).
 */
struct PqzLeg {
    std::string to_ua;
    std::string amount;
};


/**
 * One of the account's operations in `sdk.state` (spec §13.4).
 */
struct OpItem {
    std::string op;
    std::string entry;
    /**
     * `signed`, `sent`, `landed`, `reverted`, `consumed`, `expired`
     */
    std::string state;
    std::optional<uint64_t> landed_block;
};


/**
 * The payment KEM families a registration publishes a key of (ZAP-0077): private receiving is on by default, each family may
 * be switched off (its key is then published at the first receive).
 */
struct PaymentKemAttrs {
    bool zether_pool;
    bool pqz_pool;
};

namespace uniffi {
struct FfiConverterZetherAnonNoteRef;
} // namespace uniffi

/**
 * Which live note a call means, or a note an event tells of.
 */
struct ZetherAnonNoteRef {
    friend uniffi::FfiConverterZetherAnonNoteRef;
    /**
     * [`ZetherAnonNote::root`]
     */
    struct kRoot {
        uint64_t root;
    };
    /**
     * the only live note of a label, `0x` + 64 hex
     */
    struct kLabel {
        std::string label;
    };
    ZetherAnonNoteRef(kRoot variant): variant(variant) {}
    ZetherAnonNoteRef(kLabel variant): variant(variant) {}

    ZetherAnonNoteRef(const ZetherAnonNoteRef &other): variant(other.variant) {}
    ZetherAnonNoteRef(ZetherAnonNoteRef &&other): variant(std::move(other.variant)) {}

    ZetherAnonNoteRef &operator=(const ZetherAnonNoteRef &other) {
        variant = other.variant;
        return *this;
    }

    ZetherAnonNoteRef &operator=(ZetherAnonNoteRef &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kRoot, kLabel> &get_variant() const {
        return variant;
    }

private:
    std::variant<kRoot, kLabel> variant;

    ZetherAnonNoteRef();
};


/**
 * A `SubjectKey` by name: `kind` 1 a passkey (`x`, `y` P-256, `rpIdHash`, `originHash`), 2 a secp256k1 key (`x` its address
 * right-aligned, the rest 0); words as `0x` + 64 hex.
 */
struct SubjectKeyArgs {
    uint8_t kind;
    std::string x;
    std::string y;
    std::string rp_id_hash;
    std::string origin_hash;
};


/**
 * One member of an `msig` structure (CTR-UA-0009): its kind, its id (`0x` + 64 hex), its weight.
 */
struct MsigMemberArgs {
    uint16_t kind;
    std::string id;
    uint16_t weight;
};


/**
 * What a registration carries besides the key (spec §7): the PQZ key with its `R_REG` proof, the KEM key (version 0).
 */
struct RegisterAttrs {
    bool pqz_key;
    bool kem;
    /**
     * the payment KEM families published with the registration (ZAP-0077): both by default
     */
    PaymentKemAttrs payment_kem;
};


/**
 * `UAZetherUnshieldUnwrap` (`WRAPPED_ZETHER`): `amount` out of the holder's Zether account, unwrapped by leg `underlying` to
 * `recipient` (a 32-byte id: a native address zero-padded, or a derived UA in the leg's own ledger), at least `min_out` of
 * the leg. The burn proof binds `recipient` and `amount` (the contract's `unshieldWith(b, proof, x.amount, x.recipient, …)`);
 * the relayed form binds the envelope, never `unwrapBinding` (the direct call's).
 */
struct ZetherUnshieldUnwrap {
    std::string seed;
    uint32_t account;
    std::string chain;
    std::string token;
    std::string batch;
    std::string underlying;
    std::string recipient;
    std::string amount;
    std::string min_out;
    uint64_t valid_until_block;
    Envelope envelope;
    std::optional<uint32_t> table_bits;
    std::optional<uint32_t> bound_bits;
    /**
     * always absent: no form of this call has a second auditor, and one that is asked for is `SecondAuditorFormUnsupported`, before
     * anything is read (SAU-0070)
     */
    std::optional<std::string> second_auditor = std::nullopt;
};


/**
 * One entry of the list, by its public words.
 */
struct ZetherSecondAuditorEntry {
    /**
     * its position in the list
     */
    uint64_t index;
    std::string entry_ref;
    ZetherSecondAuditorForm form;
    /**
     * the payment's legs, of which the auditor may have a copy of the first alone
     */
    uint32_t legs;
    /**
     * the token's own auditor has its copy too
     */
    bool state_copy;
    /**
     * the block the payment landed in
     */
    uint64_t landed_block;
};


/**
 * `zether_anon_deposit_hidden`: a hidden amount of the wallet's Zether account into the pool.
 */
struct ZetherAnonDepositHidden {
    std::string seed;
    uint32_t account;
    std::string chain;
    std::string token;
    std::string amount;
    std::optional<AnonPayee> payee;
    std::optional<AnonPayeeTerms> confirmed;
    uint64_t valid_until_block;
    bool dummy;
    /**
     * the gateway the person confirmed, with its payee and its fee; none beside `own_account` alone
     */
    std::optional<ZetherAnonRelayer> relayer;
    /**
     * the user's own native account sends it in place of a gateway, by its address (ZAP-0059 "The own account"): with no relayer
     * and no fee, no gateway asked. Never a default; `Argument` beside a relayer
     */
    std::optional<std::string> own_account;
    /**
     * that account as the person was shown it beside what the chain ties to it, asked before anything is opened or proved
     */
    std::optional<ConfirmPayerLink> own_link;
    /**
     * the nested transfer's auditor copy; absent, the token's mode decides
     */
    std::optional<ZetherAuditorChoice> auditor;
    /**
     * the BSGS bits of the balance the proof needs, as `zether_transfer`'s
     */
    std::optional<uint32_t> table_bits;
    std::optional<uint32_t> bound_bits;
    /**
     * always absent: no form of this call has a second auditor, and one that is asked for is `SecondAuditorFormUnsupported`, before
     * anything is read (SAU-0070)
     */
    std::optional<std::string> second_auditor = std::nullopt;
};

namespace uniffi {
struct FfiConverterPqzAnonLinkAgain;
} // namespace uniffi

/**
 * A landed link to be proved again.
 */
struct PqzAnonLinkAgain {
    friend uniffi::FfiConverterPqzAnonLinkAgain;
    /**
     * the scan was not given the auditor's key at the recorded version yet: after a later one
     */
    struct kWaits {
    };
    /**
     * shown, nothing proved
     */
    struct kReady {
        std::shared_ptr<PqzAnonLinkReview> review;
    };
    PqzAnonLinkAgain(kWaits variant): variant(variant) {}
    PqzAnonLinkAgain(kReady variant): variant(variant) {}

    PqzAnonLinkAgain(const PqzAnonLinkAgain &other): variant(other.variant) {}
    PqzAnonLinkAgain(PqzAnonLinkAgain &&other): variant(std::move(other.variant)) {}

    PqzAnonLinkAgain &operator=(const PqzAnonLinkAgain &other) {
        variant = other.variant;
        return *this;
    }

    PqzAnonLinkAgain &operator=(PqzAnonLinkAgain &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kWaits, kReady> &get_variant() const {
        return variant;
    }

private:
    std::variant<kWaits, kReady> variant;

    PqzAnonLinkAgain();
};

namespace uniffi {
struct FfiConverterProfileUnlock;
} // namespace uniffi

/**
 * How a protected profile opens (spec §11): its passphrase, typed, or its platform wrap through the configured
 * authenticator's platform secret (plan W3b, spec §7.6).
 */
struct ProfileUnlock {
    friend uniffi::FfiConverterProfileUnlock;
    struct kPassphrase {
        std::shared_ptr<SecretBytes> v1;
    };
    struct kPlatform {
    };
    ProfileUnlock(kPassphrase variant): variant(variant) {}
    ProfileUnlock(kPlatform variant): variant(variant) {}

    ProfileUnlock(const ProfileUnlock &other): variant(other.variant) {}
    ProfileUnlock(ProfileUnlock &&other): variant(std::move(other.variant)) {}

    ProfileUnlock &operator=(const ProfileUnlock &other) {
        variant = other.variant;
        return *this;
    }

    ProfileUnlock &operator=(ProfileUnlock &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kPassphrase, kPlatform> &get_variant() const {
        return variant;
    }

private:
    std::variant<kPassphrase, kPlatform> variant;

    ProfileUnlock();
};


/**
 * `vault.import_words`'s request: 12 to 24 English words as a secret.
 */
struct ImportWords {
    std::string label;
    std::shared_ptr<SecretBytes> words;
    std::shared_ptr<SecretBytes> vault_passphrase;
};


/**
 * An entry that passed every check of the reader, with no amount: nothing was decrypted.
 */
struct ZetherSecondAuditorChecked {
    ZetherSecondAuditorPlace place;
    std::optional<ZetherSecondAuditorPayer> payer;
    std::string pay_id;
    /**
     * the payees whose leg the second auditor has a copy of
     */
    std::vector<std::string> payees;
};


/**
 * What a cosigner is shown before it approves.
 */
struct ZetherAnonCustody {
    uint8_t role;
    /**
     * the attested member's id. None: the version's member is not verified, and nothing may be approved
     */
    std::optional<std::string> member;
    /**
     * of a deposit: the payee the member attested; none: the group itself
     */
    std::optional<std::string> payee;
    ZetherAnonCustodian spends;
    ZetherAnonCustodian recovers;
    ZetherAnonCustodian ragequits;
};


/**
 * One line of the pool: its root, its live note (if any) and its state.
 */
struct ZetherAnonNote {
    /**
     * the line's root position, the note's identity in the pool (ZAP-0056's merge key)
     */
    uint64_t root;
    /**
     * the live note's position (none when the line ended or is not followed)
     */
    std::optional<uint64_t> position;
    /**
     * the root deposit's label
     */
    std::string label;
    /**
     * that label's depositor, `0x` + 64 hex: who can revoke a received `CREATOR` note until it is withdrawn, the token
     * paused or not (ZAP-0059), and who signs the cooperative exit (none: no deposit read has the label)
     */
    std::optional<std::string> depositor;
    /**
     * the root's value and the live note's
     */
    ZetherAnonAmount value;
    ZetherAnonAmount live_value;
    ZetherAnonNoteState state;
    std::optional<ZetherAnonExit> exit;
    /**
     * the payment KEM version a received note was delivered under
     */
    std::optional<uint64_t> kem_version;
};

namespace uniffi {
struct FfiConverterTaxSentReference;
} // namespace uniffi

/**
 * The reference of a payment its payer lists again, as its envelope or sealed form still holds it.
 */
struct TaxSentReference {
    friend uniffi::FfiConverterTaxSentReference;
    /**
     * the payment carries none
     */
    struct kNoEnvelope {
    };
    /**
     * it does not open again: its recipient's key of that version is another now, or is not there. Nothing is known of it
     */
    struct kUnavailable {
    };
    struct kOpened {
        InvoiceReference reference;
    };
    TaxSentReference(kNoEnvelope variant): variant(variant) {}
    TaxSentReference(kUnavailable variant): variant(variant) {}
    TaxSentReference(kOpened variant): variant(variant) {}

    TaxSentReference(const TaxSentReference &other): variant(other.variant) {}
    TaxSentReference(TaxSentReference &&other): variant(std::move(other.variant)) {}

    TaxSentReference &operator=(const TaxSentReference &other) {
        variant = other.variant;
        return *this;
    }

    TaxSentReference &operator=(TaxSentReference &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kNoEnvelope, kUnavailable, kOpened> &get_variant() const {
        return variant;
    }

private:
    std::variant<kNoEnvelope, kUnavailable, kOpened> variant;

    TaxSentReference();
};


/**
 * What state says of the taxed payment a credit is of.
 */
struct PqzReceivedTax {
    PqzTaxRole role;
    uint8_t tax_class;
    std::string pay_id;
};


struct Endpoint {
    EndpointList list;
    std::string label;
    std::string url;
    bool first;
};


/**
 * A DEX of the chain profile (NET-ALL-0024): its address, its liquidity mark (a module of group 11 among its `modules()`,
 * CTR-DEX-0030) and the position readers reviewed for it, each beside its position manager.
 */
struct ListedDex {
    /**
     * `0x` + 40 hex
     */
    std::string address;
    bool liquidity;
    std::vector<PositionReader> position_readers;
};


/**
 * What a seller's invoice meant: the net it states, in shielded units, the class it sells under, the tax it states as a rate or
 * as an amount in shielded units, or neither, and the reference it gave.
 */
struct ZetherTaxMeant {
    std::string net;
    uint8_t class_;
    std::optional<uint32_t> tax_rate_ppm;
    std::optional<std::string> tax_amount;
    InvoiceReference reference;
};


/**
 * A call whose later steps wait (ZAP-0078's owed-step record).
 */
struct AnonOwed {
    std::string group;
    AnonReceiveCall call;
    std::string chain;
    std::string token;
    uint64_t version;
    /**
     * the version whose record the next step waits for
     */
    uint64_t waits_for;
    /**
     * this process holds the user's confirmation: the next step needs no new one
     */
    bool confirmed;
};


/**
 * A new seed and its one reveal.
 */
struct NewSeed {
    SeedInfo info;
    std::shared_ptr<SeedBackup> backup;
};

namespace uniffi {
struct FfiConverterPqzAnonCarrier;
} // namespace uniffi

/**
 * Who sends the first spend.
 */
struct PqzAnonCarrier {
    friend uniffi::FfiConverterPqzAnonCarrier;
    /**
     * one of [`Confidential::pqz_anon_withdraw_relayers`], its fees as shown or the caller's own
     */
    struct kRelayer {
        PqzAnonRelayer relayer;
    };
    /**
     * the user's own account at fee 0: the chain then ties it to the withdrawal. `linked`: the person was shown that and chose it
     */
    struct kOwn {
        std::string account;
        bool linked;
        std::optional<std::string> fee_b;
        std::optional<std::string> fee_l;
    };
    PqzAnonCarrier(kRelayer variant): variant(variant) {}
    PqzAnonCarrier(kOwn variant): variant(variant) {}

    PqzAnonCarrier(const PqzAnonCarrier &other): variant(other.variant) {}
    PqzAnonCarrier(PqzAnonCarrier &&other): variant(std::move(other.variant)) {}

    PqzAnonCarrier &operator=(const PqzAnonCarrier &other) {
        variant = other.variant;
        return *this;
    }

    PqzAnonCarrier &operator=(PqzAnonCarrier &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kRelayer, kOwn> &get_variant() const {
        return variant;
    }

private:
    std::variant<kRelayer, kOwn> variant;

    PqzAnonCarrier();
};

namespace uniffi {
struct FfiConverterEndpointAuth;
} // namespace uniffi

struct EndpointAuth {
    friend uniffi::FfiConverterEndpointAuth;
    struct kBearer {
        Secret v1;
    };
    struct kHmac {
        Secret v1;
    };
    struct kHeader {
        std::string name;
        Secret value;
    };
    EndpointAuth(kBearer variant): variant(variant) {}
    EndpointAuth(kHmac variant): variant(variant) {}
    EndpointAuth(kHeader variant): variant(variant) {}

    EndpointAuth(const EndpointAuth &other): variant(other.variant) {}
    EndpointAuth(EndpointAuth &&other): variant(std::move(other.variant)) {}

    EndpointAuth &operator=(const EndpointAuth &other) {
        variant = other.variant;
        return *this;
    }

    EndpointAuth &operator=(EndpointAuth &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kBearer, kHmac, kHeader> &get_variant() const {
        return variant;
    }

private:
    std::variant<kBearer, kHmac, kHeader> variant;

    EndpointAuth();
};


/**
 * One leg of an entry.
 */
struct ZetherAuditLeg {
    ZetherAuditPaid to;
    /**
     * decimal, in shielded units, a decoy's 0 too; `None`: its copy did not open within the caller's bound
     */
    std::optional<std::string> amount;
};


/**
 * One reviewed value: its name (a path for a nested field, `payment.value`), the value as signed, its display form.
 */
struct ReviewField {
    std::string name;
    std::string value;
    std::string display;
    Source source;
};


/**
 * `vault.import_key`'s request (spec §6.7): a classical private key of `network` (32 bytes) as a leaf of a seed, sealed as the
 * new label vault `native-import:<network>:<n>` under the seed's vault passphrase.
 */
struct ImportKey {
    std::string seed;
    /**
     * `ua-rs`'s network name (`evm`, `cosmos`, `hedera_ecdsa`, `hedera_ed25519`, `sui`, `stellar`, `ton`, `aptos`, `solana`)
     */
    std::string network;
    std::shared_ptr<SecretBytes> secret;
    std::shared_ptr<SecretBytes> vault_passphrase;
    /**
     * user-profiles spec §7.4, CLI-UPR-0024 (plan W7): a key lock, the key sealed under this passphrase of its own
     * ([`Vault::import_key_locked`]); `None`: under the seed's unlock
     */
    std::shared_ptr<SecretBytes> key_passphrase;
};

namespace uniffi {
struct FfiConverterPublicWrapResult;
} // namespace uniffi

/**
 * One place's result (PWR-0015).
 */
struct PublicWrapResult {
    friend uniffi::FfiConverterPublicWrapResult;
    /**
     * there before this call, or made meanwhile by another sender
     */
    struct kExists {
        std::string address;
    };
    /**
     * made by this call: its receipt's `TokenCreated` and the read after it agree
     */
    struct kCreated {
        std::string address;
    };
    struct kNotPossible {
        NotPossible reason;
    };
    struct kNotNow {
        NotNow reason;
    };
    PublicWrapResult(kExists variant): variant(variant) {}
    PublicWrapResult(kCreated variant): variant(variant) {}
    PublicWrapResult(kNotPossible variant): variant(variant) {}
    PublicWrapResult(kNotNow variant): variant(variant) {}

    PublicWrapResult(const PublicWrapResult &other): variant(other.variant) {}
    PublicWrapResult(PublicWrapResult &&other): variant(std::move(other.variant)) {}

    PublicWrapResult &operator=(const PublicWrapResult &other) {
        variant = other.variant;
        return *this;
    }

    PublicWrapResult &operator=(PublicWrapResult &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kExists, kCreated, kNotPossible, kNotNow> &get_variant() const {
        return variant;
    }

private:
    std::variant<kExists, kCreated, kNotPossible, kNotNow> variant;

    PublicWrapResult();
};

namespace uniffi {
struct FfiConverterZetherAnonTaxReference;
} // namespace uniffi

/**
 * A sent envelope, opened again by its payer.
 */
struct ZetherAnonTaxReference {
    friend uniffi::FfiConverterZetherAnonTaxReference;
    /**
     * the payment has none
     */
    struct kNoEnvelope {
    };
    /**
     * it does not open again: its recipient's key of that version was not read, or is another
     */
    struct kUnavailable {
    };
    struct kOpened {
        InvoiceReference reference;
    };
    ZetherAnonTaxReference(kNoEnvelope variant): variant(variant) {}
    ZetherAnonTaxReference(kUnavailable variant): variant(variant) {}
    ZetherAnonTaxReference(kOpened variant): variant(variant) {}

    ZetherAnonTaxReference(const ZetherAnonTaxReference &other): variant(other.variant) {}
    ZetherAnonTaxReference(ZetherAnonTaxReference &&other): variant(std::move(other.variant)) {}

    ZetherAnonTaxReference &operator=(const ZetherAnonTaxReference &other) {
        variant = other.variant;
        return *this;
    }

    ZetherAnonTaxReference &operator=(ZetherAnonTaxReference &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kNoEnvelope, kUnavailable, kOpened> &get_variant() const {
        return variant;
    }

private:
    std::variant<kNoEnvelope, kUnavailable, kOpened> variant;

    ZetherAnonTaxReference();
};

namespace uniffi {
struct FfiConverterOpState;
} // namespace uniffi

/**
 * An operation's state (spec §13.5, CLI-SDK-0018): terminal only on a chain fact from a decisive read at the chain profile's final
 * block.
 */
struct OpState {
    friend uniffi::FfiConverterOpState;
    /**
     * the executed event of the operation's digest at or below the final block
     */
    struct kLanded {
        uint64_t block;
        std::string hash;
    };
    /**
     * the lane's nonce spent at the final block without that event; a replaced native send
     */
    struct kConsumed {
        Basis basis;
    };
    /**
     * an EVM native send final at or below the final block and reverted (owner 2026-11-18, ruling 4; the node's `reverted`)
     */
    struct kReverted {
        uint64_t block;
        std::string hash;
    };
    /**
     * `validUntil` below the final block's timestamp while the nonce is unspent
     */
    struct kExpired {
        Basis basis;
    };
    /**
     * anything else, with what is known (never an end)
     */
    struct kInFlight {
        InFlight detail;
    };
    OpState(kLanded variant): variant(variant) {}
    OpState(kConsumed variant): variant(variant) {}
    OpState(kReverted variant): variant(variant) {}
    OpState(kExpired variant): variant(variant) {}
    OpState(kInFlight variant): variant(variant) {}

    OpState(const OpState &other): variant(other.variant) {}
    OpState(OpState &&other): variant(std::move(other.variant)) {}

    OpState &operator=(const OpState &other) {
        variant = other.variant;
        return *this;
    }

    OpState &operator=(OpState &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kLanded, kConsumed, kReverted, kExpired, kInFlight> &get_variant() const {
        return variant;
    }

private:
    std::variant<kLanded, kConsumed, kReverted, kExpired, kInFlight> variant;

    OpState();
};


/**
 * One leg of an entry.
 */
struct PqzAuditLeg {
    PqzAuditPaid to;
    /**
     * decimal, in shielded units, a decoy's 0 too; `None`: unreadable, its copy opens to no amount
     */
    std::optional<std::string> amount;
    /**
     * of a payment with tax on a token with the opening: whether the leg's recipient can read it. `Some(false)`: the payer gave the
     * auditor a good copy and the recipient none. `None`: another entry or token, or the auditor's own opening does not open
     */
    std::optional<bool> recipient_reads;
};


/**
 * `create_se_key`: a new secure-element P-256 key under `policy`, named `name` beside seed `seed`.
 */
struct CreateSeKey {
    std::string seed;
    std::string name;
    KeyPolicy policy;
};

namespace uniffi {
struct FfiConverterUnlock;
} // namespace uniffi

/**
 * How a seed opens (spec §6.10). `Passkey` and `Platform` go through the seed's PRF envelope (plan T7).
 */
struct Unlock {
    friend uniffi::FfiConverterUnlock;
    struct kPassphrase {
        std::shared_ptr<SecretBytes> v1;
    };
    struct kPasskey {
    };
    struct kPlatform {
    };
    Unlock(kPassphrase variant): variant(variant) {}
    Unlock(kPasskey variant): variant(variant) {}
    Unlock(kPlatform variant): variant(variant) {}

    Unlock(const Unlock &other): variant(other.variant) {}
    Unlock(Unlock &&other): variant(std::move(other.variant)) {}

    Unlock &operator=(const Unlock &other) {
        variant = other.variant;
        return *this;
    }

    Unlock &operator=(Unlock &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kPassphrase, kPasskey, kPlatform> &get_variant() const {
        return variant;
    }

private:
    std::variant<kPassphrase, kPasskey, kPlatform> variant;

    Unlock();
};


/**
 * What [`super::Confidential::zether_payment_auditors`] resolves: a payment from `from_ua` to `to_uas`, its two options as on
 * [`ZetherTransfer`]. Public data, no key.
 */
struct ZetherPaymentAuditors {
    std::string chain;
    std::string token;
    std::string from_ua;
    std::vector<std::string> to_uas;
    std::optional<ZetherAuditorOf> auditor_of;
    uint8_t auditor_check;
};


/**
 * A new build read of a payment: what changed, and the word that confirms it.
 */
struct PqzTaxReread {
    /**
     * empty: nothing changed, and there is nothing to confirm
     */
    std::vector<PqzTaxChange> changes;
    /**
     * what [`super::Confidential::pqz_tax_confirm`] takes once the person has seen `changes`
     */
    std::string confirm;
};


/**
 * A page of history.
 */
struct HistoryPage {
    std::vector<HistoryItem> items;
    /**
     * on the first page (`before` none) only
     */
    std::vector<OpItem> ops;
    /**
     * where the next page starts; `None` after block 0
     */
    std::optional<Cursor> next;
};


/**
 * `vault.remove`'s request.
 */
struct Remove {
    std::string seed;
    ConfirmRemove confirm;
    std::optional<ConfirmRemoveUnbacked> unbacked;
};


/**
 * `vault.generate`'s request: the seed's label and its new vault passphrase (vault v1's rule).
 */
struct Generate {
    std::string label;
    std::shared_ptr<SecretBytes> vault_passphrase;
};


/**
 * A verifier request of a payout that its recipient is asked to sign (PQP-0143 point 4): what the spender holds of its operation, public
 * data, none of it trusted.
 */
struct PqzAnonPayoutHandoff {
    /**
     * the token's entry, and its arguments as JSON by their names
     */
    std::string entry;
    std::string args;
    /**
     * `0x` + hex, and the hash of each
     */
    std::string statement;
    std::string proof;
    std::string statement_hash;
    std::string proof_hash;
    /**
     * the operation's last block
     */
    uint64_t valid_until_block;
    /**
     * the token's verifier (`0x` + 64 hex) and its epoch as the sender read them
     */
    std::string verifier;
    uint32_t pqz_verifier_epoch;
    std::vector<PqzAnonAskedSigner> signers;
    /**
     * the last one posted for this operation: the parts held for it count on
     */
    std::optional<uint64_t> verdict_valid_until;
    /**
     * the sender's own name of the operation, given back as it is
     */
    std::string origin;
};


/**
 * A prepared update: its write and `scaas-ua`'s warnings (`plan_msig_update`, none a refusal), in their `Debug` form.
 */
struct MsigUpdatePlan {
    std::shared_ptr<RegistryWrite> write;
    std::vector<std::string> warnings;
};


/**
 * What a wallet shows of one wrap before it moves value into it (PWR-0015), read from the token and the factory.
 */
struct PublicWrapFacts {
    std::string wrap;
    WrapKind wrap_kind;
    uint8_t d;
    /**
     * always shown, never only its symbol
     */
    std::string underlying;
    /**
     * "public wrap" only when `infoOf(wrap).creatorId` is the public creator on the chain profile's factory; never from a name
     */
    std::optional<std::string> label;
    /**
     * `infoOf(wrap).creatorId`, `0x` + 64 hex
     */
    std::string creator_id;
    bool admin_zero;
    /**
     * `features()`, `0x` hex
     */
    std::string features;
    /**
     * the underlying's leg: `num` and `den` as read (a public wrap's is `1` and `10^(D − d)`), decimal
     */
    std::string rate_num;
    std::string rate_den;
    /**
     * whether the leg takes a wrap: false for good once a guardian disabled it
     */
    bool wrap_enabled;
    /**
     * the reason it was disabled with (PFS-0023); `None`: none given, or not disabled
     */
    std::optional<std::string> disable_reason;
    /**
     * `rescueTo()`: a surplus on this wrap is swept by anyone to this address
     */
    std::string rescue_to;
    /**
     * `poolOn()`: the wrap's anonymity pool is on (PWR-0015's facts; review C-2 / E-4)
     */
    bool pool_on;
    uint64_t version;
    /**
     * `isTokenDeprecated(kind, version)`
     */
    bool deprecated;
    /**
     * the confidential side is classical (the Zether wrap)
     */
    bool classical;
    std::vector<PublicWrapWarning> warnings;
};


/**
 * A slot of an inner `msig`: its index there and its key.
 */
struct MsigLeafValue {
    uint16_t index;
    SlotKey key;
};


/**
 * One copy for its second auditor to open to someone else.
 */
struct ZetherSecondAuditorDisclosureRequest {
    ZetherSecondAuditorReadRequest entry;
    /**
     * the leg
     */
    uint64_t index;
};


/**
 * A listed payment KEM version and what it is for this wallet.
 */
struct ZetherAnonVersion {
    uint64_t version;
    ZetherAnonVersionUse used;
};


/**
 * What one member's wallet made of a group's public deposit ([`super::Confidential::zether_anon_deposit_propose`]): with the
 * fields of the request it was built from, all another signer needs to prepare the same one. It is handed to the group's
 * members over their own transport. Before the deposit lands a stranger who holds it can link the group to the coming
 * deposit: `right_pair`, `salt`, `label`, `leaf` and `delivery` are the very words the chain then shows, `nonce` counts the group's
 * public deposits, and `builder` names a person or a device. It holds no opening and no secret, and it is not the
 * attestation: it proves nothing of who built it or whom it pays.
 */
struct ZetherAnonGroupDeposit {
    /**
     * the depositor's `poolNonce` it was built at
     */
    uint64_t nonce;
    std::string right_pair;
    std::string salt;
    ZetherAnonDelivery delivery;
    /**
     * the deposit's label and the note's leaf as the builder states them; every call derives both again from the public
     * fields and refuses another of either (`LeafMismatch`)
     */
    std::string label;
    std::string leaf;
    /**
     * on a group-key UA, how the builder calls itself: shown as a statement that is not verified. None on an `msig`, whose
     * builder the attestation names
     */
    std::optional<std::string> builder;
};


/**
 * Why a payment does not fit: its two figures, the chain's two limits (`regular_cap` `None`: the chain names none) and what
 * would fit.
 */
struct TaxFit {
    uint64_t regular_gas;
    /**
     * regular and state gas together
     */
    uint64_t total_gas;
    std::optional<uint64_t> regular_cap;
    uint64_t block_gas_limit;
    std::vector<TaxFitOffer> fits;
};


/**
 * `delete`'s name typed again (spec §10), compared by `name_key`.
 */
struct ConfirmDeleteProfile {
    std::shared_ptr<SecretBytes> name;
};


/**
 * `vault.derive_child`'s request: a stored seed (never a hidden set), the child's label and vault passphrase.
 */
struct DeriveChild {
    std::string parent;
    std::string label;
    std::shared_ptr<SecretBytes> vault_passphrase;
};


/**
 * What [`super::Confidential::zether_anon_custody_attest`] answers.
 */
struct ZetherAnonCustodyAttested {
    /**
     * JSON text `{msig, member, role, record}`, `record` the decoded fields this seed rebuilt
     */
    std::string shown;
    /**
     * once `confirmed` was that text
     */
    std::optional<ZetherAnonCustodyAttestation> attestation;
};


/**
 * How an item is kept: on this device only, out of cloud backups, behind user presence.
 */
struct StorePolicy {
    bool device_only;
    bool no_cloud_backup;
    Presence user_presence;
};


/**
 * One credit of the account.
 */
struct ZetherReceived {
    uint64_t pending_seq;
    /**
     * decimal, in shielded units, of the account's own leg; `None`: not read, never 0
     */
    std::optional<std::string> amount;
    ZetherReceivedFrom from;
    /**
     * the second auditor the payment names; `None`: none, or a credit that was not read
     */
    std::optional<ZetherSecondAuditorOf> second_auditor;
};


/**
 * The public parts of a payment with tax, and its reference. The legs are the net, the tax and, with a fee payee, the hidden fee,
 * in this order.
 */
struct PqzAuditTax {
    uint8_t tax_class;
    std::string payee;
    std::string tax_account;
    /**
     * `None`: no hidden fee
     */
    std::optional<std::string> fee_payee;
    std::string pay_id;
    /**
     * `None`: the payment gave none on chain, or the token has no opening, on which no auditor reads one
     */
    std::optional<InvoiceReference> reference;
};


/**
 * Every key version's balance of `signer` on `token` and their sum (P-T16-5): versions `0..=latest`, `latest` the registry's
 * `pqzVersions` word read with version 0's words; each version a [`super::Confidential::pqz_balance`] read of its own fixed
 * word set (R1 to R7), decrypted by its own key.
 */
struct PqzBalanceAll {
    /**
     * the sum, decimal
     */
    std::string amount;
    /**
     * version `i`'s balance at index `i`
     */
    std::vector<PqzBalance> versions;
};


/**
 * The envelope of an owner statement's relayed form (`UARollOverSigned`, `UASetRollOverMode`): the Zether UA's own lane.
 */
struct OwnerRelay {
    std::string batch;
    Envelope envelope;
};


/**
 * A registration carrying its PQZ key's proof as the SDK quoted it at prepare (owner 2026-11-20): one transaction, or two
 * (`register` without the proof, then `storePqzPop`, F22's restart-safe flow) when the one transaction's gas is above 66 %
 * of the chain's block gas limit (owner 2026-12-02, was half) or its regular gas above the per-transaction cap; each
 * step's gas and the total.
 */
struct RegistrationGas {
    /**
     * 1 or 2
     */
    uint32_t transactions;
    /**
     * the steps prepared, in the order they land (after a restart between the two, the second alone)
     */
    std::vector<StepGas> steps;
    /**
     * the steps' gas added; `None` when a step's is not known
     */
    std::optional<uint64_t> total_gas;
};


/**
 * A taxed payment's credit to the UA: its own leg alone (ZPX-0012).
 */
struct ZetherAnonTaxCredit {
    /**
     * the payment's nullifier, `0x` + 64 hex
     */
    std::string nf;
    ZetherTaxReceiver receiver;
    /**
     * `unknown` without the Zether account's key
     */
    ZetherAnonAmount amount;
    std::string payee;
    std::string tax_account;
    /**
     * the class of the payment's record, which the payer named
     */
    uint8_t tax_class;
    std::string pay_id;
    /**
     * out of the envelope sealed to this account; `None` without one it can open
     */
    std::optional<InvoiceReference> reference;
    /**
     * the second auditor the payment names; `None`: none
     */
    std::optional<ZetherSecondAuditorOf> second_auditor;
};


struct CredentialRef {
    std::string chain_profile;
    EndpointList list;
    std::string label;
    CredentialKind kind;
    std::optional<std::string> file;
    std::optional<std::string> env;
};


/**
 * A scan or a notes read of one pool on a spend handle.
 */
struct ZetherAnonScanRequest {
    /**
     * the open set (a seed's main set or a hidden set of this session)
     */
    std::string seed;
    /**
     * the UA whose pool notes these are, `0x` + 64 hex
     */
    std::string ua;
    std::string chain;
    /**
     * the Zether token, `0x` + 40 hex
     */
    std::string token;
    /**
     * the wallet's Zether account whose UA is `ua` (ZAP-0053 (1), (3)): its key reads the own hidden deposits' values
     * and the received hidden credits; none: no own transfer to the sink is matched (no own hidden deposit is found) and
     * no credit is read
     */
    std::optional<uint32_t> account;
    /**
     * the device's discrete-log table and bound for those amounts, as `zether_balance`'s (none: the prover's); a device
     * with no memory for the table refuses the scan (`InternalFault`): give a smaller one
     */
    std::optional<uint32_t> table_bits;
    std::optional<uint32_t> bound_bits;
    /**
     * under `NAMED_ASP`: posted roots' lists; those of a window root are kept for the next scans, so each is handed once
     */
    std::optional<ZetherAnonAspLists> asp;
};

namespace uniffi {
struct FfiConverterSetting;
} // namespace uniffi

struct Setting {
    friend uniffi::FfiConverterSetting;
    struct kCaps {
        std::optional<std::string> chain;
        Caps caps;
    };
    struct kDefaultChain {
        std::string v1;
    };
    struct kStrictMajority {
        std::string v1;
    };
    struct kEndpoint {
        std::string chain;
        EndpointList list;
        std::string label;
        std::optional<std::string> host;
    };
    struct kFirst {
        std::string chain;
        EndpointList list;
        std::string label;
    };
    struct kIdleLock {
        uint64_t v1;
    };
    struct kClipboard {
    };
    Setting(kCaps variant): variant(variant) {}
    Setting(kDefaultChain variant): variant(variant) {}
    Setting(kStrictMajority variant): variant(variant) {}
    Setting(kEndpoint variant): variant(variant) {}
    Setting(kFirst variant): variant(variant) {}
    Setting(kIdleLock variant): variant(variant) {}
    Setting(kClipboard variant): variant(variant) {}

    Setting(const Setting &other): variant(other.variant) {}
    Setting(Setting &&other): variant(std::move(other.variant)) {}

    Setting &operator=(const Setting &other) {
        variant = other.variant;
        return *this;
    }

    Setting &operator=(Setting &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kCaps, kDefaultChain, kStrictMajority, kEndpoint, kFirst, kIdleLock, kClipboard> &get_variant() const {
        return variant;
    }

private:
    std::variant<kCaps, kDefaultChain, kStrictMajority, kEndpoint, kFirst, kIdleLock, kClipboard> variant;

    Setting();
};


/**
 * The payment's reference. Its commitment goes on chain with a fresh salt; the salt and the number are in the review as
 * `reference.salt` and `reference.payNo`, for the seller, and nowhere on chain.
 */
struct PqzTaxReference {
    /**
     * `payNo`, `0x` + 64 hex; `None`: 0, or the invoice's
     */
    std::optional<std::string> pay_no;
    PqzTaxSeal seal;
    /**
     * no reference at all, which the chain shows as such
     */
    bool without;
};


/**
 * A signed operation handed off (spec §27.5 (c)): the operation's named fields as signed (canonical), its signature in the
 * entry's form, the signer's subject id and kind. It holds no secret; who holds it can land it, never redirect it.
 */
struct SignedOpBlob {
    /**
     * 1
     */
    uint32_t v;
    /**
     * the chain profile's `chain_uid` (`0x` + 64 hex)
     */
    std::string chain_uid;
    /**
     * `evm`, `soroban`
     */
    std::string family;
    /**
     * the domain's contract, the token (`0x` + 40 hex; a `C…` on Soroban)
     */
    std::string contract;
    /**
     * the contract function (`mtxPay`, `mtxCancelNonce`, …; `pay`, `transfer`, `burn` on Soroban)
     */
    std::string entry;
    /**
     * the signed struct
     */
    std::string name;
    /**
     * the domain kind (`token`)
     */
    std::string kind;
    /**
     * the struct's fields, canonical (an unbound `relayer` and `feeRecipient` 0)
     */
    Value message;
    /**
     * what the entry takes unsigned beside them (a pay's `meta`, …)
     */
    Value extra;
    /**
     * the signature in the entry's form (`bytes`, a `UASig`)
     */
    Value signature;
    /**
     * the signer's subject id (the lane's `from`)
     */
    std::string signer;
    /**
     * the signer's kind (a UA kind, 0 a native EVM key)
     */
    uint16_t signer_kind;
    /**
     * the transfer on ids (`mtxExecuteTransfer`)
     */
    bool ids;
};


/**
 * What a member's wallet made of its `msig`'s hidden deposit; the rest of the operation is the request's own.
 */
struct PqzAnonGroupDepositHidden {
    /**
     * the nonce of the `msig` on the request's batch, decimal
     */
    std::string nonce;
    /**
     * the debit's statement and its proof
     */
    std::string statement;
    std::string proof;
    std::string own_tag;
    /**
     * the salt and the sealed memo; empty where the token's disclosure is by a bundle
     */
    std::string memo;
    /**
     * `0x` + 128 hex
     */
    std::string commitment;
    PqzAnonDelivery delivery;
};


/**
 * An `msig` structure: the threshold and the members, in slot order.
 */
struct MsigStructureArgs {
    uint16_t threshold;
    std::vector<MsigMemberArgs> members;
};


/**
 * The comparison, each value beside the invoice's.
 */
struct TaxSellerMatch {
    /**
     * the payment is the invoice's: nothing differs and everything the invoice states was compared
     */
    bool paid;
    std::vector<TaxDifference> differences;
    std::string pay_id;
    /**
     * the commitment of the invoice's reference
     */
    std::optional<std::string> invoice_pay_id;
    std::optional<uint64_t> net;
    /**
     * the invoice's price in shielded units; `None` too where it is no whole number of them (a suggestion a buyer rounds)
     */
    std::optional<uint64_t> invoice_net;
    uint8_t tax_class;
    /**
     * that class under the words of the landing
     */
    TaxClassView terms;
    TaxKnown tax;
    /**
     * the tax the invoice asks of the net paid: its amount, or its rate of that net
     */
    std::optional<uint64_t> invoice_tax;
};


/**
 * What a member's wallet made of its `msig`'s public deposit; the rest of the struct is the request's own.
 */
struct PqzAnonGroupDepositPublic {
    /**
     * the nonce of the `msig` on the request's batch, decimal
     */
    std::string nonce;
    std::string salt;
    /**
     * `0x` + 128 hex
     */
    std::string precommitment;
    PqzAnonDelivery delivery;
};


/**
 * An account's freeze record (`freezeOf(account)`), with the latest act on it. One that ran out keeps its reference.
 */
struct FreezeRecord {
    uint64_t until;
    uint64_t episode_start;
    uint64_t issuer_cooldown_until;
    bool record_backed;
    /**
     * the order behind a record-backed freeze
     */
    std::optional<std::string> record_id;
    /**
     * the reference of the latest act; `None`: no act on this account
     */
    std::optional<std::string> ref_id;
    std::optional<AdminAct> act;
};


/**
 * The second auditor's opening of one copy (SAU-0050): a proof of the amount, which binds the chain and the token. Of a payment from a
 * balance the token's disclosure contract checks it; of a payout of the pool, whoever receives it, against the credit's record.
 */
struct ZetherSecondAuditorDisclosure {
    ZetherSecondAuditorPlace place;
    uint64_t index;
    /**
     * decimal, in shielded units
     */
    std::string amount;
    /**
     * the opening's kind at the disclosure contract
     */
    uint8_t kind;
    std::string opening;
};


/**
 * What a cosigner is shown before it approves.
 */
struct PqzAnonCustody {
    uint8_t role;
    /**
     * `None`: the version's member is not verified, and nothing is approved by default
     */
    std::optional<std::string> member;
    /**
     * of a deposit: the payee the member attested; none: the group itself
     */
    std::optional<std::string> payee;
    PqzAnonCustodian spends;
    PqzAnonCustodian recovers;
    PqzAnonCustodian ragequits;
};

namespace uniffi {
struct FfiConverterPqzAnonOwed;
} // namespace uniffi

/**
 * Where what a spend owes stands, at the app's call.
 */
struct PqzAnonOwed {
    friend uniffi::FfiConverterPqzAnonOwed;
    /**
     * nothing is owed: the spend's payout and its link are on the chain, by the last scan
     */
    struct kLanded {
    };
    /**
     * no scan holds, by the present list and policy, what it is built from: after the next one
     */
    struct kWaits {
    };
    /**
     * the fee fixed by the first spend is below every relayer's quote
     */
    struct kFeeBelowEveryQuote {
        std::vector<PqzAnonOwedExit> exits;
    };
    /**
     * to be sent
     */
    struct kReady {
        std::shared_ptr<Prepared> prepared;
    };
    PqzAnonOwed(kLanded variant): variant(variant) {}
    PqzAnonOwed(kWaits variant): variant(variant) {}
    PqzAnonOwed(kFeeBelowEveryQuote variant): variant(variant) {}
    PqzAnonOwed(kReady variant): variant(variant) {}

    PqzAnonOwed(const PqzAnonOwed &other): variant(other.variant) {}
    PqzAnonOwed(PqzAnonOwed &&other): variant(std::move(other.variant)) {}

    PqzAnonOwed &operator=(const PqzAnonOwed &other) {
        variant = other.variant;
        return *this;
    }

    PqzAnonOwed &operator=(PqzAnonOwed &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kLanded, kWaits, kFeeBelowEveryQuote, kReady> &get_variant() const {
        return variant;
    }

private:
    std::variant<kLanded, kWaits, kFeeBelowEveryQuote, kReady> variant;

    PqzAnonOwed();
};

namespace uniffi {
struct FfiConverterPqzAnonStepTwo;
} // namespace uniffi

/**
 * Where an own hidden deposit's step 2 stands, at the app's call.
 */
struct PqzAnonStepTwo {
    friend uniffi::FfiConverterPqzAnonStepTwo;
    /**
     * the note is in the pool at a final block: nothing is owed
     */
    struct kLanded {
    };
    /**
     * not final yet: `op`, an operation of this install that is out, may land: follow it, or send it again by `resend`; none: whoever
     * sent it, it is at the head alone, and a reorganisation may still take it back
     */
    struct kWaits {
        std::optional<std::string> op;
    };
    /**
     * to be sent
     */
    struct kReady {
        std::shared_ptr<Prepared> prepared;
    };
    PqzAnonStepTwo(kLanded variant): variant(variant) {}
    PqzAnonStepTwo(kWaits variant): variant(variant) {}
    PqzAnonStepTwo(kReady variant): variant(variant) {}

    PqzAnonStepTwo(const PqzAnonStepTwo &other): variant(other.variant) {}
    PqzAnonStepTwo(PqzAnonStepTwo &&other): variant(std::move(other.variant)) {}

    PqzAnonStepTwo &operator=(const PqzAnonStepTwo &other) {
        variant = other.variant;
        return *this;
    }

    PqzAnonStepTwo &operator=(PqzAnonStepTwo &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kLanded, kWaits, kReady> &get_variant() const {
        return variant;
    }

private:
    std::variant<kLanded, kWaits, kReady> variant;

    PqzAnonStepTwo();
};


/**
 * What [`Confidential::pqz_anon_custody_attest`] answers.
 */
struct PqzAnonCustodyAttested {
    /**
     * JSON text `{msig, member, role, payee, record}`, `record` the decoded fields this seed rebuilt
     */
    std::string shown;
    /**
     * once `confirmed` was that text
     */
    std::optional<PqzAnonCustodyAttestation> attestation;
};


/**
 * The words a landed taxed payment was held to (PFS-0011, PFS-0012), read from state by the versions its record keeps: what
 * was in force in its own block, whatever changed since. Every amount is in shielded units, the public fee too.
 */
struct TaxLanding {
    /**
     * the class's words; `retired` is false: it was not when the payment landed
     */
    TaxClassView terms;
    /**
     * the least net amount
     */
    uint64_t min_amt;
    /**
     * a hidden fee's least rate and least amount; 0 and 0 without a hidden fee
     */
    uint32_t fee_rate_min_ppm;
    uint64_t fee_floor;
    /**
     * the public fee as its statement holds it, decimal, in shielded units: the token pays `fee * shieldScale` public base units
     */
    std::string fee;
};


/**
 * The SDK's caps and queues (spec §4). The fee caps are the app's to set for its chains; the defaults below are a floor
 * against a runaway quote, never a value assumed of a chain.
 */
struct Limits {
    /**
     * decimal wei
     */
    std::string max_fee_per_gas;
    /**
     * the total cap of a transaction's gas limit, regular + EIP-8037 state gas (ARCH-POS-0033): `None` the chain's block gas
     * limit (66 % of it where a rule names the block share: a registry write's step, a group registration); a value lowers it
     */
    std::optional<uint64_t> max_gas;
    /**
     * the cap of a transaction's regular gas (ARCH-POS-0033): `None` the chain profile's `tx_gas_cap` (none where it names
     * none); a value lowers it
     */
    std::optional<uint64_t> max_regular_gas;
    /**
     * decimal wei
     */
    std::string max_cost;
    uint64_t watch_poll_ms;
    /**
     * accounts × chains × tokens per poll
     */
    uint32_t max_watch;
    /**
     * scrypt, Argon2id, proofs, slow key generation at once
     */
    uint32_t max_concurrent_heavy;
    /**
     * the longest an operation's `validUntil` may lie ahead of the SDK's clock, in seconds (the signing check's window), where
     * a chain profile names none
     */
    uint64_t max_valid_secs;
    uint32_t event_queue;
    /**
     * how long a terminal operation row stays in `sdk.state` after it ended, in seconds (default 90 days); a non-terminal row
     * is never pruned (owner 2026-11-19, T13b ruling 2)
     */
    uint64_t state_retention_secs;
    /**
     * the most a family's native transaction may cost its payer, per chain profile, as a decimal string in the chain's
     * smallest unit (spec §27.5 (e): fee + storage + forward; plan T41): never from an endpoint. A chain without its row
     * spends nothing natively (`FeeAboveCap`: fail closed). EVM's self-relay keeps `max_cost`
     */
    std::vector<NativeCap> max_native_cost;
    /**
     * the set of `validUntilBlock` offsets of a pool withdraw, in blocks from the current one (ZAP-0052; owner 2026-12-24): a
     * withdraw names one of them, never a block of its own. `ZetherPoolRelease::valid_blocks` of a chain profile overrides the set
     */
    std::vector<uint64_t> pool_valid_blocks;
    /**
     * how long past the chain head's time a PQZ verdict must still be valid to be attached or sent, in seconds (OPL-0003;
     * owner 2026-12-09, default 180): the block that includes the transaction is later than the head
     */
    uint64_t verdict_margin_secs;
};


/**
 * `UAZetherTransferSingle`: `amount` from the holder's Zether account (`seed`, `account`) to `to_ua` (a registered Zether
 * UA), the proof valid until block `valid_until_block`.
 */
struct ZetherTransfer {
    std::string seed;
    uint32_t account;
    std::string chain;
    std::string token;
    std::string batch;
    std::string to_ua;
    std::string amount;
    uint64_t valid_until_block;
    Envelope envelope;
    /**
     * the BSGS bits of the balance the proof needs (`None`: the facade's defaults)
     */
    std::optional<uint32_t> table_bits;
    std::optional<uint32_t> bound_bits;
    /**
     * the auditor choice ([`ZetherAuditorChoice`]; `None`: the token's mode decides)
     */
    std::optional<ZetherAuditorChoice> auditor = std::nullopt;
    /**
     * whose auditor the payment names ([`ZetherAuditorOf`]; `None`: the sender's)
     */
    std::optional<ZetherAuditorOf> auditor_of = std::nullopt;
    /**
     * the check flag the sender signs (ABS-0015): 0 none, 1 the auditor is the sender's, 2 every recipient's
     */
    uint8_t auditor_check = 0U;
    /**
     * the refused payment this one builds again, by its operation id: built on its nonce. Once that is spent: `PaymentLanded` where
     * one of its attempts landed, `PaymentNonceSpent` where another operation took it
     */
    std::optional<std::string> rebuilds = std::nullopt;
};


/**
 * One entry of the list, by its public words.
 */
struct PqzSecondAuditorEntry {
    /**
     * its position in the list
     */
    uint64_t index;
    std::string entry_ref;
    PqzSecondAuditorForm form;
    /**
     * the payment's legs, of which the auditor may have a copy of the first alone
     */
    uint32_t legs;
    /**
     * the token's own auditor has its copy too
     */
    bool state_copy;
    /**
     * the block the payment landed in
     */
    uint64_t landed_block;
};


/**
 * The payment's reference. Its commitment goes on chain with a fresh salt, one for every try of the payment; the salt and the
 * number are in the review as `reference.salt` and `reference.payNo`, for the seller, and nowhere on chain.
 */
struct ZetherTaxReference {
    /**
     * `payNo`, `0x` + 64 hex; `None`: 0, or the invoice's
     */
    std::optional<std::string> pay_no;
    ZetherTaxSeal seal;
    /**
     * no reference at all, which the chain shows as such
     */
    bool without;
};


/**
 * A registered version and its use.
 */
struct PqzAnonVersion {
    uint64_t version;
    PqzAnonVersionUse used;
    /**
     * its registered key is not this key's: another seed of the same UA (an `msig`'s) made it, and no delivery sent under it opens here
     */
    bool outside;
};


/**
 * What a submitter kept of its step-2 job and hands the depositor (PQP-0094): public data, none of it trusted.
 */
struct PqzAnonHandoff {
    /**
     * the step-2 struct: its deposit, its leaf (`0x` + 128 hex) and its last block
     */
    uint64_t deposit_no;
    std::string leaf;
    uint64_t valid_until_block;
    /**
     * `0x` + hex, and the hash of each
     */
    std::string statement;
    std::string proof;
    std::string statement_hash;
    std::string proof_hash;
    /**
     * the token's verifier (`0x` + 64 hex) and its epoch as the submitter read them
     */
    std::string verifier;
    uint32_t pqz_verifier_epoch;
    std::vector<PqzAnonAskedSigner> signers;
    /**
     * the last one the submitter posted for this job: the parts held for it count on
     */
    std::optional<uint64_t> verdict_valid_until;
    /**
     * the submitter's own name of its job, given back as it is
     */
    std::string origin;
};

namespace uniffi {
struct FfiConverterSmartCall;
} // namespace uniffi

/**
 * The call of a `SmartKeyAccount`'s `Execute` (spec §13.2): decoded, or opaque under the marker.
 */
struct SmartCall {
    friend uniffi::FfiConverterSmartCall;
    /**
     * an ERC-20 `transfer(to, amount)` of `token` held by the account
     */
    struct kTransfer {
        std::string token;
        std::string to;
        std::string amount;
    };
    /**
     * `account.initiateRecovery(key)`: the signer's account is `account`'s guardian (CTR-ACC-0003)
     */
    struct kInitiateRecovery {
        std::string account;
        SubjectKeyArgs key;
    };
    /**
     * any other call: `OpaqueCallRefused` without the marker
     */
    struct kOpaque {
        std::string target;
        std::string value;
        std::string data;
        std::optional<AllowOpaqueCall> allow;
    };
    SmartCall(kTransfer variant): variant(variant) {}
    SmartCall(kInitiateRecovery variant): variant(variant) {}
    SmartCall(kOpaque variant): variant(variant) {}

    SmartCall(const SmartCall &other): variant(other.variant) {}
    SmartCall(SmartCall &&other): variant(std::move(other.variant)) {}

    SmartCall &operator=(const SmartCall &other) {
        variant = other.variant;
        return *this;
    }

    SmartCall &operator=(SmartCall &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kTransfer, kInitiateRecovery, kOpaque> &get_variant() const {
        return variant;
    }

private:
    std::variant<kTransfer, kInitiateRecovery, kOpaque> variant;

    SmartCall();
};


/**
 * A base row (gas table v2, owner 2026-11-19): the execution gas of `entry` (`mtxCancelNonce`, `mtxExecuteTransfer`, …) on a
 * contract of domain kind `kind` (`token`, `zether`, `pqz`, `wallet`, `account`, `dex`, `gov_router`), on a lane whose nonce
 * is 0 (`fresh`) or above, signed by the reference signer, a native EVM key (its path makes no registry call).
 */
struct GasBase {
    std::string entry;
    std::string kind;
    /**
     * a pool entry's variant (PQP-0118, ZAP-0078: "The row's key"): the values of the entry's measured columns, in the table's
     * order; `None`: an entry without one
     */
    std::optional<std::string> variant;
    bool fresh;
    uint64_t gas;
    /**
     * the part that grows with an input's length (owner 2026-11-19, ruling B)
     */
    std::optional<GasPerByte> per_byte;
    /**
     * the fixed gas added when the operation saves its `PayMeta` record (owner 2026-11-19, ruling 1)
     */
    std::optional<uint64_t> save;
    /**
     * the gas added when the operation's fee is > 0, measured paying a recipient holding nothing (owner 2026-11-19, ruling 3)
     */
    std::optional<uint64_t> fee_extra;
    /**
     * the regular gas a derived-UA signer adds on this entry over the native reference signer, beyond its verify row (owner
     * 2026-11-19, A1: a derived id's ledger debit); added when the signer is a derived UA. `None`: nothing added
     */
    std::optional<uint64_t> ua_extra;
    /**
     * the part that grows with a count the operation names (owner 2026-11-19, I1); `None`: no count, nothing added
     */
    std::optional<GasPerItem> per_item;
    /**
     * a second part that grows with another count of the same call, added as `per_item` is (wave-2 review B-2: a session's
     * creation counts its members, and apart the wraps it carries, which a split sends fewer of); `None`: none
     */
    std::optional<GasPerItem> per_item_also;
    /**
     * the row's regular gas, its figure's part EIP-7825's per-transaction cap holds under EIP-8037 (controller call, owner
     * auto-run 2026-11-19; at a count of 0 on a counted row, whose `per_item` then carries its slope); `None`: the whole
     * figure is held to the cap
     */
    std::optional<uint64_t> regular;
};


/**
 * `UAAttrs`, named.
 */
struct AttrsArgs {
    std::string pqz_key;
    std::string pqz_pop_hash;
    KemArgs kem;
    std::string kem_pk_hash;
};


/**
 * The second auditor's opening of one copy (SAU-0050): a proof of the amount for the token's `verifyTransferAmountSecondAuditor`.
 */
struct PqzSecondAuditorDisclosure {
    PqzSecondAuditorPlace place;
    uint32_t index;
    /**
     * decimal, in shielded units
     */
    std::string amount;
    /**
     * the opening's kind at that view
     */
    uint8_t kind;
    /**
     * the version the entry records of the key it is opened under
     */
    uint64_t key_version;
    std::string opening;
};


/**
 * What the invoice is read against: the payment's chain and token, the buyer, the token's classes in force and its scale.
 */
struct InvoiceToken {
    std::string chain_uid;
    std::string token;
    std::string buyer;
    std::vector<TaxClassView> classes;
    /**
     * public base units a shielded unit, decimal
     */
    std::string shield_scale;
};


/**
 * The sources of a quote's figure: its base row's and its verify row's (owner 2026-11-19, part 3b). An app's figure, one
 * total, is `App` for both; a native send's estimate `Estimate` for both.
 */
struct GasSources {
    GasFrom base;
    GasFrom verify;
};


/**
 * The pool and the key a view-key call names.
 */
struct ZetherAnonViewScope {
    /**
     * the open set: whose pool keys are exported, or beside which an import is kept
     */
    std::string seed;
    /**
     * the UA, `0x` + 64 hex
     */
    std::string ua;
    std::string chain;
    std::string token;
    ZetherAnonTier tier;
    /**
     * one payment KEM version's incoming key; none: the shared key, or the full one
     */
    std::optional<uint64_t> version;
};


/**
 * A pay's `PayMeta` v3 (CTR-MTX-0026): committed to by the signed `entryRef` (`metaPayId`).
 */
struct PayMeta {
    /**
     * `0x` + 64 hex; `None`: derived from the pay's canonical terms (owner 2026-11-19, ruling D: a retry of the same pay takes
     * the same pay lane, however its ids and amounts are spelt)
     */
    std::optional<std::string> salt;
    /**
     * a UUIDv7 in its text form, or `0x` + 64 hex; `None`: no number
     */
    std::optional<std::string> pay_no;
    /**
     * store the payment's record under `pay_no` on chain
     */
    bool save;
    PayBody body;
};


/**
 * `vault.derive_from_key`'s request (root (d)): a 32-byte key of `network` (`evm` only: `Argument` otherwise), the derivation
 * passphrase (empty, or ≥ 10 code points), the seed-set number `index`, the new seed's label and vault passphrase.
 */
struct DeriveFromKey {
    std::string label;
    std::string network;
    std::shared_ptr<SecretBytes> key;
    std::shared_ptr<SecretBytes> derivation_passphrase;
    uint32_t index;
    std::shared_ptr<SecretBytes> vault_passphrase;
};


/**
 * A verify row (gas table v2): what a signer of UA kind `signer` (`0`: a native EVM key, the reference) adds over the
 * reference signer's execution gas.
 */
struct GasVerify {
    uint16_t signer;
    uint64_t gas;
    /**
     * the signer kind's signature length in calldata, `UASig` key data and signature ABI-padded (owner 2026-11-19, ruling
     * 2; for an `msig`, per member); the quote adds 64 gas a byte of it. Required in every row (owner 2026-11-19, A4); a
     * variable-length kind's longest (A5)
     */
    uint64_t sig_bytes;
    /**
     * a safety margin added to the row's gas, where the kind's worst case cannot be determined and the row is the most
     * expensive of many measurements (owner 2026-11-19, the sampled check's ruling 2 (b)); 0 when absent
     */
    uint64_t margin;
    /**
     * the part that grows with a count of the signer's (owner 2026-11-19, I1: `members`, a `0x0121` UA's n); `None`: none
     */
    std::optional<GasPerItem> per_item;
    /**
     * the registry line's columns (spec 2026-11-19-registry-verify-only-kinds §12, CTR-UA-0065); all absent: the holder's own
     * check on any registry (every row before the line)
     */
    GasLine line;
};


/**
 * The key a view-key call names, and the chain whose registry it is held to.
 */
struct PqzAnonViewScope {
    /**
     * the open set: whose pool keys are exported, or beside which an import is kept
     */
    std::string seed;
    /**
     * the UA, `0x` + 64 hex; an import's: the watched one, as its user names it
     */
    std::string ua;
    std::string chain;
    PqzAnonTier tier;
    /**
     * one payment KEM version's incoming key; none: the shared key, or the full one
     */
    std::optional<uint64_t> version;
};


/**
 * What to show of an invoice before the person chooses.
 */
struct InvoiceOffer {
    /**
     * the classes the invoice can be paid in, in the token's order
     */
    std::vector<TaxClassView> classes;
    /**
     * the classes it could be paid in were they not retired, none of them a choice: what a buyer who paid in one before is told
     */
    std::vector<TaxClassView> retired;
    /**
     * the invoice states no tax: an untaxed payment is a choice too
     */
    bool untaxed;
    /**
     * the invoice's price; editable unless `price_fixed`
     */
    std::optional<std::string> price;
    bool price_fixed;
    bool signed_;
};


/**
 * What the buyer chose and confirmed.
 */
struct InvoiceChoice {
    /**
     * the price, decimal public base units; `None`: the invoice's
     */
    std::optional<std::string> price;
    std::optional<TaxChoice> pay;
    /**
     * the person saw that the invoice is not signed and goes on
     */
    bool unsigned_confirmed;
};


/**
 * A received hidden credit (ZAP-0053 (3)): the kind-3 spend's nullifier and the amount recovered from the slots of
 * `poolCredits[nf]` with the Zether account's key.
 */
struct ZetherAnonCredit {
    /**
     * `0x` + 64 hex
     */
    std::string nf;
    ZetherAnonAmount amount;
    /**
     * the second auditor the payment names; `None`: none
     */
    std::optional<ZetherSecondAuditorOf> second_auditor;
};


/**
 * A decoded amount-hidden payment request, by its fields. An absent field is `None`, never a zero.
 */
struct TaxInvoice {
    std::string chain_uid;
    std::string token;
    /**
     * the seller's UA
     */
    std::string to;
    /**
     * the only UA that may pay it
     */
    std::optional<std::string> payer;
    /**
     * the price before tax, decimal public base units
     */
    std::optional<std::string> amount;
    std::optional<uint32_t> tax_rate_ppm;
    std::optional<std::string> tax_amount;
    std::optional<InvoiceReference> reference;
    /**
     * unix seconds
     */
    std::optional<uint64_t> valid_until;
};

namespace uniffi {
struct FfiConverterExecuteCall;
} // namespace uniffi

/**
 * A mandate wallet's call (spec §13.2): decoded, or opaque under the marker.
 */
struct ExecuteCall {
    friend uniffi::FfiConverterExecuteCall;
    /**
     * an ERC-20 `transfer(to, amount)` of `token` held by the wallet
     */
    struct kTransfer {
        std::string token;
        std::string to;
        std::string amount;
    };
    /**
     * any other call: `OpaqueCallRefused` without the marker
     */
    struct kOpaque {
        std::string target;
        std::string value;
        std::string data;
        std::optional<AllowOpaqueCall> allow;
    };
    ExecuteCall(kTransfer variant): variant(variant) {}
    ExecuteCall(kOpaque variant): variant(variant) {}

    ExecuteCall(const ExecuteCall &other): variant(other.variant) {}
    ExecuteCall(ExecuteCall &&other): variant(std::move(other.variant)) {}

    ExecuteCall &operator=(const ExecuteCall &other) {
        variant = other.variant;
        return *this;
    }

    ExecuteCall &operator=(ExecuteCall &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kTransfer, kOpaque> &get_variant() const {
        return variant;
    }

private:
    std::variant<kTransfer, kOpaque> variant;

    ExecuteCall();
};


/**
 * One leg of a taxed payment as the auditor sees it, as `ZetherAnonAuditLeg`.
 */
struct ZetherAnonAuditLegValue {
    /**
     * the account it is paid to, `0x` + 64 hex
     */
    std::string to;
    ZetherAnonAuditLegAmount amount;
};


/**
 * `UAZetherUnshield`: `amount` out of the holder's Zether account to `recipient` (a 32-byte id).
 */
struct ZetherUnshield {
    std::string seed;
    uint32_t account;
    std::string chain;
    std::string token;
    std::string batch;
    std::string recipient;
    std::string amount;
    uint64_t valid_until_block;
    Envelope envelope;
    std::optional<uint32_t> table_bits;
    std::optional<uint32_t> bound_bits;
    /**
     * always absent: no form of this call has a second auditor, and one that is asked for is `SecondAuditorFormUnsupported`, before
     * anything is read (SAU-0070)
     */
    std::optional<std::string> second_auditor = std::nullopt;
};


/**
 * `UAZetherTransfer` / `UAZetherTransferCompact`: the real `recipients` and `decoys` legs of amount 0 drawn uniformly from
 * the registry's `0x0141` list (CTR-UA-0029, the default), every leg's position shuffled. `decoy_fee`: the per-leg fee the
 * token pays (decimal, `"0"` none; the token's `minDecoyFee` is the contract's check). `ua_signer_gas`: the Zether UA's
 * verify gas the prover's gas-cap check adds for the relayed build (zether-prover `uaSignerGas`), the app's figure: a verify
 * row for `0x0141` in the gas tables (chain → module → reference) wins over it (owner 2026-11-19, P1).
 */
struct ZetherTransferMulti {
    std::string seed;
    uint32_t account;
    std::string chain;
    std::string token;
    std::string batch;
    std::vector<ZetherLeg> recipients;
    uint32_t decoys;
    std::string decoy_fee;
    uint64_t ua_signer_gas;
    uint64_t valid_until_block;
    Envelope envelope;
    std::optional<uint32_t> table_bits;
    std::optional<uint32_t> bound_bits;
    /**
     * the auditor choice ([`ZetherAuditorChoice`]; `None`: the token's mode decides)
     */
    std::optional<ZetherAuditorChoice> auditor = std::nullopt;
    /**
     * whose auditor the payment names ([`ZetherAuditorOf`]; `None`: the sender's)
     */
    std::optional<ZetherAuditorOf> auditor_of = std::nullopt;
    /**
     * the check flag the sender signs (ABS-0015): 0 none, 1 the auditor is the sender's, 2 every recipient's
     */
    uint8_t auditor_check = 0U;
    /**
     * the refused payment this one builds again, by its operation id: built on its nonce. Once that is spent: `PaymentLanded` where
     * one of its attempts landed, `PaymentNonceSpent` where another operation took it
     */
    std::optional<std::string> rebuilds = std::nullopt;
    /**
     * a second auditor for this payment alone ([`ZetherSecondAuditor`]; `None`: none, and the SDK never proposes one): the payment is
     * then `UAZetherTransferSecondAuditor`, reviewed first by [`super::Confidential::zether_transfer_second_auditor_review`]
     */
    std::optional<ZetherSecondAuditor> second_auditor = std::nullopt;
};

namespace uniffi {
struct FfiConverterAnonReceiveTerm;
} // namespace uniffi

/**
 * What the user confirms before anything is signed or given out (ZAP-0075).
 */
struct AnonReceiveTerm {
    friend uniffi::FfiConverterAnonReceiveTerm;
    /**
     * the version receives for these tokens alone, every pair named
     */
    struct kDedicated {
        uint64_t version;
        std::vector<AnonDedication> tokens;
    };
    /**
     * the request names no key: a payment made on it can be undeliverable
     */
    struct kKeyUnnamed {
    };
    /**
     * anyone may land the signed request once it left this wallet
     */
    struct kAnyoneMayLand {
    };
    /**
     * payers by UA use this until a new request lands (ARCH-POS-0031)
     */
    struct kNotice {
        AnonPaymentNotice v1;
    };
    AnonReceiveTerm(kDedicated variant): variant(variant) {}
    AnonReceiveTerm(kKeyUnnamed variant): variant(variant) {}
    AnonReceiveTerm(kAnyoneMayLand variant): variant(variant) {}
    AnonReceiveTerm(kNotice variant): variant(variant) {}

    AnonReceiveTerm(const AnonReceiveTerm &other): variant(other.variant) {}
    AnonReceiveTerm(AnonReceiveTerm &&other): variant(std::move(other.variant)) {}

    AnonReceiveTerm &operator=(const AnonReceiveTerm &other) {
        variant = other.variant;
        return *this;
    }

    AnonReceiveTerm &operator=(AnonReceiveTerm &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kDedicated, kKeyUnnamed, kAnyoneMayLand, kNotice> &get_variant() const {
        return variant;
    }

private:
    std::variant<kDedicated, kKeyUnnamed, kAnyoneMayLand, kNotice> variant;

    AnonReceiveTerm();
};


/**
 * The token's pause (`regulatedConfig()`), with the latest act on it.
 */
struct PauseRecord {
    uint64_t paused_until;
    uint64_t cooldown_until;
    /**
     * the reference of the latest act; `None`: never paused
     */
    std::optional<std::string> ref_id;
    std::optional<AdminAct> act;
};


/**
 * `export`'s name typed again (spec §10.1), compared by `name_key`.
 */
struct ConfirmExportProfile {
    std::shared_ptr<SecretBytes> name;
};


/**
 * A scoped key's registration as the chain has it.
 */
struct PqzScopedKeyRegistration {
    /**
     * what [`Account::pqz_scoped_key_registration`] takes, after a restart too
     */
    std::string id;
    ScopedKeyStage stage;
    /**
     * the write to post now
     */
    std::optional<RegistryJob> job;
};


/**
 * What [`UserProfiles::import`] applies: the review's settings confirmed by item id, and the new passphrase's KDF
 * parameters (`None`: 64 MiB / 3).
 */
struct ImportChoices {
    std::vector<uint32_t> confirm;
    std::optional<KdfParams> kdf;
};


/**
 * An account's balances at one block.
 */
struct Balances {
    uint64_t block;
    /**
     * the native balance of an address or a native id (`None` for a derived UA: it holds no native coin)
     */
    std::optional<std::string> native;
    std::vector<TokenBalance> tokens;
};


/**
 * A verdict request (spec §9.3): the verifier's named fields of the operation (`op`: `{entry, args, binding?, amount?,
 * recipient?, unwrap?}`, the proof-carrying entry and its argument struct, as `POST /v1/pqz-verdict` takes them), the
 * statement the token rebuilds and the proof, `0x` hex.
 */
struct PqzVerdictRequest {
    std::string chain;
    std::string token;
    Value op;
    std::string statement;
    std::string proof;
};


/**
 * `vault.derive_from_signature`'s request (root (c)): the external wallet's account and the seed-set number `set` it signed
 * for, its two signatures of [`Vault::key_derivation_typed_data`] (65 bytes each; a 64-byte EIP-2098 one goes through
 * [`Vault::signature_from_compact`] first), the derivation passphrase (≥ 10 code points), the new seed's label and vault
 * passphrase.
 */
struct DeriveFromSignature {
    std::string label;
    /**
     * `0x` and 40 hex digits, any case
     */
    std::string account;
    uint32_t set;
    std::shared_ptr<SecretBytes> signature1;
    std::shared_ptr<SecretBytes> signature2;
    std::shared_ptr<SecretBytes> derivation_passphrase;
    std::shared_ptr<SecretBytes> vault_passphrase;
};


/**
 * An `msig` on the chain profile's registry (`msig_state`).
 */
struct MsigState {
    std::string ua;
    /**
     * the structure the id derives from (`registrationOf`)
     */
    MsigStructureArgs first;
    /**
     * the current threshold (`msigOf`)
     */
    uint16_t threshold;
    /**
     * the current slots, disabled ones included
     */
    std::vector<MsigSlotState> slots;
    /**
     * `msigStateOf`'s update counter (0: never updated here)
     */
    uint64_t version;
    /**
     * the weight of the slots enabled and accepted
     */
    uint32_t active_weight;
    /**
     * that weight reaches the threshold: until then the `msig` authorizes nothing (CTR-UA-0037)
     */
    bool active;
};


/**
 * [`Wallet::create_public_wraps`]'s result: one result per `d`, the transactions this call sent (`0x` + 64 hex) and their
 * operations, each written ahead of its broadcast and followed by `Op::state` (CLI-SDK-0009; review Codex C-3).
 */
struct PublicWrapsCreated {
    WrapKind wrap_kind;
    PublicWrapResult d0;
    PublicWrapResult d2;
    PublicWrapResult d6;
    std::vector<std::string> sends;
    std::vector<std::string> ops;
};


/**
 * An invoice as its seller hands it over. Whoever pays it checks it: nothing here says that `signed` is good.
 */
struct IssuedInvoice {
    TaxInvoice invoice;
    /**
     * `None`: not signed
     */
    std::optional<InvoiceSigned> signed_;
};


/**
 * One taxed payment's credit to the account: its own leg's amount alone.
 */
struct ZetherTaxReceived {
    uint64_t pending_seq;
    ZetherTaxReceiver receiver;
    /**
     * decimal, in shielded units
     */
    std::string amount;
    /**
     * the payer and the payment's reference; `None`: paid from the pool, whose payer no state names
     */
    std::optional<std::string> from_ua;
    std::optional<std::string> entry_ref;
    /**
     * a payment from the pool: its spend's nullifier
     */
    std::optional<std::string> nullifier;
    /**
     * the class of the payment's record, which the payer named
     */
    uint8_t tax_class;
    /**
     * that class and the other words the payment was held to, as they were when it landed
     */
    TaxLanding landing;
    std::string pay_id;
    std::string payee;
    std::string tax_account;
    /**
     * out of the envelope sealed to this account; `None` without one it can open
     */
    std::optional<InvoiceReference> reference;
    /**
     * the second auditor the payment names; `None`: none
     */
    std::optional<ZetherSecondAuditorOf> second_auditor;
};

namespace uniffi {
struct FfiConverterPqzAnonTaxNext;
} // namespace uniffi

/**
 * Where a taxed payment stands, at the app's call.
 */
struct PqzAnonTaxNext {
    friend uniffi::FfiConverterPqzAnonTaxNext;
    /**
     * its next transaction, or why there is none now; nothing changed since the confirmation
     */
    struct kOwed {
        PqzAnonOwed v1;
    };
    /**
     * a value is not what was confirmed, or nothing kept says what was: shown, and nothing is built before
     * [`Confidential::pqz_anon_tax_pay`]
     */
    struct kConfirm {
        std::shared_ptr<PqzAnonTaxReview> v1;
    };
    PqzAnonTaxNext(kOwed variant): variant(variant) {}
    PqzAnonTaxNext(kConfirm variant): variant(variant) {}

    PqzAnonTaxNext(const PqzAnonTaxNext &other): variant(other.variant) {}
    PqzAnonTaxNext(PqzAnonTaxNext &&other): variant(std::move(other.variant)) {}

    PqzAnonTaxNext &operator=(const PqzAnonTaxNext &other) {
        variant = other.variant;
        return *this;
    }

    PqzAnonTaxNext &operator=(PqzAnonTaxNext &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kOwed, kConfirm> &get_variant() const {
        return variant;
    }

private:
    std::variant<kOwed, kConfirm> variant;

    PqzAnonTaxNext();
};


/**
 * One payment as its second auditor reads it (SAU-0042).
 */
struct ZetherSecondAuditorRead {
    ZetherSecondAuditorPlace place;
    /**
     * `None`: a payout of the pool, which names no payer
     */
    std::optional<ZetherSecondAuditorPayer> payer;
    /**
     * the payment's reference, 32 bytes; 0: the payer gave none, and this payment is not told from an equal one
     */
    std::string pay_id;
    /**
     * the legs the second auditor has a copy of, each with its amount
     */
    std::vector<ZetherAuditLeg> legs;
};


/**
 * [`Wallet::public_wraps`]: the six places by name, the underlying's decimals, the pair `(wrap_kind, d)` the SDK names with its
 * reason, and the facts of each wrap there.
 */
struct PublicWraps {
    std::string underlying;
    PublicWrapPlaces zether;
    PublicWrapPlaces pqz;
    /**
     * `decimals()` of the underlying at the read's block; none: unreadable
     */
    std::optional<uint8_t> decimals;
    WrapKind default_kind;
    uint8_t default_d;
    std::string default_reason;
    std::vector<PublicWrapFacts> facts;
};


/**
 * `zether_anon_withdraw_hidden`: a hidden amount of a note to a recipient's Zether account.
 */
struct ZetherAnonWithdrawHidden {
    ZetherAnonScanRequest scan;
    ZetherAnonNoteRef note;
    /**
     * as [`ZetherAnonWithdraw::position`]
     */
    uint64_t position;
    /**
     * the recipient's Zether UA and its key, both from the recipient (ZAP-0056): neither is looked up
     */
    std::string recipient;
    /**
     * `Y_rcpt`, `0x` + 256 hex
     */
    std::string y_rcpt;
    std::string amount;
    std::vector<ZetherAnonRelayer> relayers;
    /**
     * the user's own native account sends it in place of a gateway, by its address (ZAP-0059 "The own account"): with no relayer
     * and no fee, no gateway asked. Never a default; `Argument` beside a relayer
     */
    std::optional<std::string> own_account;
    /**
     * that account as the person was shown it beside what the chain ties to it, asked before anything is opened or proved
     */
    std::optional<ConfirmPayerLink> own_link;
    /**
     * the auditor's copy; absent, the token's mode decides
     */
    std::optional<ZetherAuditorChoice> auditor;
    std::optional<AnonPayee> payee;
    std::optional<AnonPayeeTerms> confirmed;
    std::optional<std::string> change;
    uint64_t valid_blocks;
    /**
     * a second auditor for this payment alone ([`ZetherSecondAuditor`]; `None`: none, and the SDK never proposes one), reviewed first
     * by [`super::Confidential::zether_anon_withdraw_hidden_second_auditor_review`]
     */
    std::optional<ZetherSecondAuditor> second_auditor = std::nullopt;
};


/**
 * A public deposit of the `msig` as its cosigners are asked to sign it.
 */
struct ZetherAnonCustodyDeposit {
    std::string denomination;
    /**
     * the payee's five terms, as this device shows them; none: the `msig` itself
     */
    std::optional<AnonPayeeTerms> payee;
    uint64_t valid_until_block;
    /**
     * what the building member's wallet made ([`super::Confidential::zether_anon_deposit_propose`])
     */
    ZetherAnonGroupDeposit built;
};


/**
 * One payment as its second auditor reads it (SAU-0042).
 */
struct PqzSecondAuditorRead {
    PqzSecondAuditorPlace place;
    /**
     * `None`: a payout of the pool, which names no payer
     */
    std::optional<PqzSecondAuditorPayer> payer;
    /**
     * the payment's reference, 32 bytes; 0: the payer gave none, and this payment is not told from an equal one
     */
    std::string pay_id;
    /**
     * the legs the second auditor has a copy of, each with its amount; an unreadable copy is no 0
     */
    std::vector<PqzAuditLeg> legs;
};


struct ReviewItem {
    uint32_t id;
    bool kept;
    Setting setting;
};


/**
 * One attempt of a withdraw as [`super::Confidential::zether_anon_withdraw_state`] shows it.
 */
struct ZetherAnonAttempt {
    /**
     * the operation id its `submit` answered
     */
    std::string op;
    /**
     * by a chain fact alone: whatever its relayer answers, it may land until its last block
     */
    OpState state;
    std::string relayer;
    std::string fee;
    uint64_t valid_until_block;
    /**
     * what its gateway reports of the job, its words: a hint that ends nothing
     */
    std::optional<std::string> job;
    std::optional<std::string> job_reason;
    /**
     * the payout and the change it was confirmed with; none while the wallet that keeps them is not open
     */
    std::optional<std::string> amount;
    std::optional<std::string> change;
};


/**
 * One write of an unsigned registration as its reviewer sees it.
 */
struct UnsignedWrite {
    std::string entry;
    /**
     * every named field, a signature still to make among them as empty
     */
    std::vector<ReviewField> review;
    /**
     * the gas table's figure at the longest signature the signer makes: the gas limit and its regular part
     */
    StepGas gas;
    /**
     * the most the transaction can cost, in wei, at the fees read for this review
     */
    std::string max_cost;
    /**
     * how many signatures of the UA it takes
     */
    uint32_t signatures;
};

namespace uniffi {
struct FfiConverterZetherAnonAuditAmount;
} // namespace uniffi

/**
 * An amount as the auditor sees it.
 */
struct ZetherAnonAuditAmount {
    friend uniffi::FfiConverterZetherAnonAuditAmount;
    /**
     * public on chain: a public deposit's denomination, a public payout or ragequit
     */
    struct kPublic {
        std::string amount;
    };
    /**
     * the auditor's copy, a genuine 0 too
     */
    struct kValue {
        std::string amount;
    };
    /**
     * the record has no copy for an auditor (never a 0)
     */
    struct kAbsent {
    };
    /**
     * a taxed payment's: its legs in order, the net, the tax and with a hidden fee that fee, each to its own account
     */
    struct kTaxed {
        std::vector<ZetherAnonAuditLeg> legs;
    };
    /**
     * a copy above the device's bound
     */
    struct kAboveBound {
    };
    /**
     * not this auditor's record, or one whose words do not hold together: the reason is not told
     */
    struct kRefused {
    };
    ZetherAnonAuditAmount(kPublic variant): variant(variant) {}
    ZetherAnonAuditAmount(kValue variant): variant(variant) {}
    ZetherAnonAuditAmount(kAbsent variant): variant(variant) {}
    ZetherAnonAuditAmount(kTaxed variant): variant(variant) {}
    ZetherAnonAuditAmount(kAboveBound variant): variant(variant) {}
    ZetherAnonAuditAmount(kRefused variant): variant(variant) {}

    ZetherAnonAuditAmount(const ZetherAnonAuditAmount &other): variant(other.variant) {}
    ZetherAnonAuditAmount(ZetherAnonAuditAmount &&other): variant(std::move(other.variant)) {}

    ZetherAnonAuditAmount &operator=(const ZetherAnonAuditAmount &other) {
        variant = other.variant;
        return *this;
    }

    ZetherAnonAuditAmount &operator=(ZetherAnonAuditAmount &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kPublic, kValue, kAbsent, kTaxed, kAboveBound, kRefused> &get_variant() const {
        return variant;
    }

private:
    std::variant<kPublic, kValue, kAbsent, kTaxed, kAboveBound, kRefused> variant;

    ZetherAnonAuditAmount();
};

namespace uniffi {
struct FfiConverterMsigSlotValue;
} // namespace uniffi

/**
 * One slot of an `msig` signature (`KeyRef::Msig`), as `MsigSlot`.
 */
struct MsigSlotValue {
    friend uniffi::FfiConverterMsigSlotValue;
    /**
     * the signing (or native) member at `index` signs with `key`
     */
    struct kMember {
        uint16_t index;
        SlotKey key;
    };
    /**
     * the `msig` member at `index` signs by its own slots, one level down
     */
    struct kMsig {
        uint16_t index;
        std::vector<MsigLeafValue> members;
    };
    /**
     * the slot at `index` already signed on another device: its `MemberSig` JSON as `Op::member_sign` returned it
     */
    struct kSigned {
        uint16_t index;
        std::string member;
    };
    MsigSlotValue(kMember variant): variant(variant) {}
    MsigSlotValue(kMsig variant): variant(variant) {}
    MsigSlotValue(kSigned variant): variant(variant) {}

    MsigSlotValue(const MsigSlotValue &other): variant(other.variant) {}
    MsigSlotValue(MsigSlotValue &&other): variant(std::move(other.variant)) {}

    MsigSlotValue &operator=(const MsigSlotValue &other) {
        variant = other.variant;
        return *this;
    }

    MsigSlotValue &operator=(MsigSlotValue &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kMember, kMsig, kSigned> &get_variant() const {
        return variant;
    }

private:
    std::variant<kMember, kMsig, kSigned> variant;

    MsigSlotValue();
};


/**
 * An issued invoice after the check of its signature (the payment request format's own, by the seller's UA).
 */
struct CheckedInvoice {
    TaxInvoice invoice;
    /**
     * the payee signed these fields; `false`: no signature. A wrong one is refused, never told here
     */
    bool signed_;
};


/**
 * A hidden fee that does not fit the connected chain where a public one does (SAU-0070): refused, never replaced. The payment with
 * the public fee is built only when the caller asks for that one.
 */
struct HiddenFeeFit {
    /**
     * the payment as asked, with the chain's limits; what fits is `WithoutHiddenFee`
     */
    TaxFit hidden;
    /**
     * the same payment with a public fee in its place
     */
    uint64_t public_regular_gas;
    uint64_t public_total_gas;
};


/**
 * The rows of a gas table: base and verify, looked up independently (spec §13.3). The quote's figure is base + verify.
 */
struct GasRows {
    std::vector<GasBase> base;
    std::vector<GasVerify> verify;
};

namespace uniffi {
struct FfiConverterPqzReceivedFrom;
} // namespace uniffi

/**
 * Where a received PQZ credit came from.
 */
struct PqzReceivedFrom {
    friend uniffi::FfiConverterPqzReceivedFrom;
    /**
     * the shields and wrap-shields of one block: `total` records, `payers` the first of them; more payers where it is above
     * their number
     */
    struct kShield {
        std::vector<PqzShieldPayer> payers;
        uint32_t total;
    };
    /**
     * a transfer: the sender and its counter, and the leg of it that is this UA's
     */
    struct kTransfer {
        std::string entry_ref;
        std::string from_ua;
        uint64_t send_counter;
        uint32_t leg;
        std::optional<PqzReceivedTax> tax;
    };
    /**
     * a payout of the pool, by its spend's nullifier, `0x` + 128 hex
     */
    struct kPool {
        std::string entry_ref;
        std::string nullifier;
        std::optional<PqzReceivedTax> tax;
    };
    /**
     * the blob of the slot names no payment to this UA: told, never guessed
     */
    struct kUnresolved {
        std::string blob;
    };
    PqzReceivedFrom(kShield variant): variant(variant) {}
    PqzReceivedFrom(kTransfer variant): variant(variant) {}
    PqzReceivedFrom(kPool variant): variant(variant) {}
    PqzReceivedFrom(kUnresolved variant): variant(variant) {}

    PqzReceivedFrom(const PqzReceivedFrom &other): variant(other.variant) {}
    PqzReceivedFrom(PqzReceivedFrom &&other): variant(std::move(other.variant)) {}

    PqzReceivedFrom &operator=(const PqzReceivedFrom &other) {
        variant = other.variant;
        return *this;
    }

    PqzReceivedFrom &operator=(PqzReceivedFrom &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kShield, kTransfer, kPool, kUnresolved> &get_variant() const {
        return variant;
    }

private:
    std::variant<kShield, kTransfer, kPool, kUnresolved> variant;

    PqzReceivedFrom();
};


/**
 * A UA's payment KEM versions and what each is for on one chain.
 */
struct PqzAnonVersions {
    std::vector<PqzAnonVersion> versions;
    AnonPaymentNotice notice;
};

namespace uniffi {
struct FfiConverterPqzAnonAuditAmount;
} // namespace uniffi

/**
 * An amount as the auditor sees it, the smallest unit, decimal.
 */
struct PqzAnonAuditAmount {
    friend uniffi::FfiConverterPqzAnonAuditAmount;
    /**
     * public on chain
     */
    struct kPublic {
        std::string amount;
    };
    /**
     * the auditor's copy, a genuine 0 too
     */
    struct kValue {
        std::string amount;
    };
    /**
     * the record has no copy for an auditor
     */
    struct kAbsent {
    };
    /**
     * a withdraw's first step, not paid yet: its amount is in no ciphertext so far
     */
    struct kPending {
    };
    /**
     * another epoch's auditor's, or under a key of this UA that is not this wallet's; also a key that no source gave yet, which the
     * next audit asks for again
     */
    struct kNotThisKey {
    };
    /**
     * a taxed payout: what each leg is, the net, the tax and, with a fee payee, the hidden fee, an amount `None` where its copy opens
     * to none; and the payment's public words with its reference
     */
    struct kTaxed {
        std::vector<PqzAuditLeg> legs;
        PqzAuditTax tax;
    };
    /**
     * this auditor's by its words, and the copy does not open to an amount, or its blob does not parse
     */
    struct kRefused {
    };
    PqzAnonAuditAmount(kPublic variant): variant(variant) {}
    PqzAnonAuditAmount(kValue variant): variant(variant) {}
    PqzAnonAuditAmount(kAbsent variant): variant(variant) {}
    PqzAnonAuditAmount(kPending variant): variant(variant) {}
    PqzAnonAuditAmount(kNotThisKey variant): variant(variant) {}
    PqzAnonAuditAmount(kTaxed variant): variant(variant) {}
    PqzAnonAuditAmount(kRefused variant): variant(variant) {}

    PqzAnonAuditAmount(const PqzAnonAuditAmount &other): variant(other.variant) {}
    PqzAnonAuditAmount(PqzAnonAuditAmount &&other): variant(std::move(other.variant)) {}

    PqzAnonAuditAmount &operator=(const PqzAnonAuditAmount &other) {
        variant = other.variant;
        return *this;
    }

    PqzAnonAuditAmount &operator=(PqzAnonAuditAmount &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kPublic, kValue, kAbsent, kPending, kNotThisKey, kTaxed, kRefused> &get_variant() const {
        return variant;
    }

private:
    std::variant<kPublic, kValue, kAbsent, kPending, kNotThisKey, kTaxed, kRefused> variant;

    PqzAnonAuditAmount();
};


/**
 * One balance entry as its recorded auditor reads it.
 */
struct ZetherAuditRead {
    std::string entry_ref;
    std::string from_ua;
    uint64_t send_counter;
    ZetherAuditEntry entry;
    /**
     * the auditor the entry records, which is this key's account, and the line it stood on
     */
    std::string auditor;
    ZetherAuditLine line;
    std::vector<ZetherAuditLeg> legs;
    /**
     * of a taxed payment alone
     */
    std::optional<ZetherAuditTax> tax;
    /**
     * the final block all of it was read at
     */
    uint64_t block;
    std::string block_hash;
};


/**
 * A scoped key's registration as the holder is shown it: what the signature is over, who has to post the writes, and what the key's
 * exposure means where it has one. The signing takes it back as it was shown.
 */
struct PqzScopedKeyReview {
    std::vector<ReviewField> fields;
};


/**
 * A payment with tax from the pool, as its payer reads it back from state alone (PPX-0013, PPX-0044): the stored ciphertexts are the
 * ones this wallet's seed encrypts.
 */
struct PqzAnonTaxPaid {
    /**
     * `0x` + 64 hex each
     */
    std::string payee;
    std::string tax_account;
    /**
     * `None`: no hidden fee
     */
    std::optional<std::string> fee_payee;
    uint8_t tax_class;
    std::string pay_id;
    /**
     * decimal, in shielded units
     */
    PqzTaxSentAmounts amounts;
    TaxSentReference reference;
};


/**
 * The entries from `from` to `next`, each payment once: two entries are two payments, whatever reference they carry.
 */
struct PqzSecondAuditorList {
    std::string chain_uid;
    std::string token;
    std::vector<PqzSecondAuditorEntry> entries;
    /**
     * positions whose reference names no entry of this list at this position: told, never counted
     */
    std::vector<uint64_t> refused;
    /**
     * what the next call takes as `from`
     */
    uint64_t next;
    bool complete;
    /**
     * the final block all of it was read at, and the nodes that served it
     */
    uint64_t block;
    std::string block_hash;
    std::vector<std::string> sources;
};


/**
 * One taxed payment the holder made, as its record and its key say. The holder's key vouches for `send_counter` and
 * `balance_left` alone. The parties, `tax_class`, `pay_id` and `amounts` are as good as the nodes that answered: the memo has no
 * tag of its own, so a node that lies can show others. Where they decide something, read by the agreement of nodes (the chain
 * profile's majority option).
 */
struct PqzTaxSentPayment {
    uint64_t send_counter;
    std::string entry_ref;
    uint8_t tax_class;
    std::string payee;
    std::string tax_account;
    /**
     * `None`: no hidden fee
     */
    std::optional<std::string> fee_payee;
    std::string pay_id;
    /**
     * the balance the payment left, decimal, in shielded units
     */
    std::string balance_left;
    /**
     * `None`: the token keeps no memo, or this one does not name the payment's parties
     */
    std::optional<PqzTaxSentAmounts> amounts;
    TaxSentReference reference;
};


struct ChainSettings {
    std::vector<Endpoint> endpoints;
    bool strict_majority;
    Caps caps;
};


/**
 * What a taxed payment will do, for the person to see before anything is proven.
 */
struct ZetherTaxReview {
    /**
     * the amounts, the class with its bounds, the accounts, the auditor, who reads the reference, what to be wary of
     * (`warning.…`)
     */
    std::vector<ReviewField> fields;
    /**
     * what a new read replaced since the person last confirmed this payment
     */
    std::vector<ZetherTaxChange> changes;
    /**
     * what [`super::Confidential::prepare_zether_tax_payment`] takes once the person has seen all of it
     */
    std::string confirm;
};


/**
 * A taxed payment to the seller as the chain holds it.
 */
struct TaxReceived {
    std::string chain_uid;
    std::string token;
    std::string entry_ref;
    uint64_t block;
    /**
     * the payer; `None`: paid from the pool, whose payer no state names
     */
    std::optional<std::string> from;
    std::string payee;
    std::string tax_account;
    std::string pay_id;
    /**
     * the class the payment's record names
     */
    uint8_t tax_class;
    /**
     * that class and the other words the payment was held to, as they were when it landed
     */
    TaxLanding landing;
    /**
     * the reference out of the payee's envelope, `None` without one it can open
     */
    std::optional<InvoiceReference> reference;
    /**
     * public base units a shielded unit, decimal
     */
    std::string shield_scale;
};


/**
 * What a payment with a second auditor will do, for the person to see before anything is proven.
 */
struct PqzSecondReview {
    /**
     * the payment, the token's auditor, and every statement on the second one (`secondAuditor.…`)
     */
    std::vector<ReviewField> fields;
    /**
     * what [`PqzSecondAuditor::confirm`] takes once the person has seen all of it
     */
    std::string confirm;
};


/**
 * What a payment with a second auditor will do, for the person to see before anything is proven.
 */
struct ZetherSecondReview {
    /**
     * the payment, the token's auditor, and every statement on the second one (`secondAuditor.…`)
     */
    std::vector<ReviewField> fields;
    /**
     * what [`ZetherSecondAuditor::confirm`] takes once the person has seen all of it
     */
    std::string confirm;
};


/**
 * A single-key registration's arguments by name, as `scaas-ua`'s `registration_args` gives them: `register` (`kind`,
 * `keyData`) or `registerWebAuthn` (`key`); bytes as `0x` hex.
 */
struct RegisterArgs {
    std::string entry;
    std::optional<uint16_t> kind;
    std::optional<std::string> key_data;
    std::optional<WebAuthnArgs> key;
    AttrsArgs attrs;
    std::string pqz_pop;
    std::string pop;
};


/**
 * `zether_anon_withdraw`: a public amount of a note to a recipient, the rest its change.
 */
struct ZetherAnonWithdraw {
    /**
     * the pool, the UA whose note it is and how it is scanned
     */
    ZetherAnonScanRequest scan;
    ZetherAnonNoteRef note;
    /**
     * the live note's position as the note list showed it: once a spend moved the note on, the same request is `Argument`, never
     * a second payment from its change (ZAP-0060)
     */
    uint64_t position;
    ZetherAnonLeg leg;
    /**
     * `0x` + 64 hex
     */
    std::string recipient;
    std::string amount;
    /**
     * the gateways the person confirmed, each with its payee and its fee: the first is the one this build is for, a later
     * attempt for another of them at that fee needs no new confirmation (ZAP-0059)
     */
    std::vector<ZetherAnonRelayer> relayers;
    /**
     * the user's own native account sends it in place of a gateway, by its address (ZAP-0059 "The own account"): with no relayer
     * and no fee, no gateway asked. Never a default; `Argument` beside a relayer
     */
    std::optional<std::string> own_account;
    /**
     * that account as the person was shown it beside what the chain ties to it, asked before anything is opened or proved
     */
    std::optional<ConfirmPayerLink> own_link;
    /**
     * under `CREATOR`: whom the change pays; none: the wallet itself
     */
    std::optional<AnonPayee> payee;
    std::optional<AnonPayeeTerms> confirmed;
    /**
     * the amount that payee receives, when the person chose it (ZAP-0059's chosen change)
     */
    std::optional<std::string> change;
    /**
     * one of the chain's offsets of `validUntilBlock` from the head's block (ZAP-0052)
     */
    uint64_t valid_blocks;
    /**
     * always absent: no form of this call has a second auditor, and one that is asked for is `SecondAuditorFormUnsupported`, before
     * anything is read (SAU-0070)
     */
    std::optional<std::string> second_auditor = std::nullopt;
};


/**
 * `zether_anon_ragequit_prove`: the owner's half of the cooperative exit.
 */
struct ZetherAnonRagequitProve {
    ZetherAnonScanRequest scan;
    ZetherAnonNoteRef note;
    ZetherAnonRagequitTerms confirmed;
    uint64_t valid_until_block;
};


/**
 * What its payer recovers of a taxed payment from the pool's pages and its seed.
 */
struct ZetherAnonTaxDetail {
    std::string nf;
    std::string payee;
    std::string tax_account;
    std::optional<std::string> fee_payee;
    uint8_t tax_class;
    std::string pay_id;
    /**
     * the parts of the payment's `total` as the payer's own memo states them, so `unverified`: their sum alone is checked
     */
    ZetherAnonAmount net;
    ZetherAnonAmount tax;
    ZetherAnonAmount hidden_fee;
    /**
     * what the envelopes to the payee and to the tax account hold
     */
    ZetherAnonTaxReference payee_reference;
    ZetherAnonTaxReference tax_reference;
    /**
     * the second auditor the payment names; `None`: none
     */
    std::optional<ZetherSecondAuditorOf> second_auditor;
};


/**
 * What [`user_profiles_new`] takes (spec §11): the load check (as `BindingConfig`), the root, every profile's `Sdk` limits
 * (`max_concurrent_heavy` also the profiles' Argon2id limiter) and this device's largest Argon2id memory in KiB.
 */
struct ProfilesConfig {
    uint32_t expect_api;
    uint64_t need_features;
    std::string root;
    Limits limits;
    /**
     * this device's largest Argon2id memory in KiB (spec §7.5): 1,048,576 (1 GiB) on a desktop, 262,144 (256 MiB) on a phone
     * and in a browser (review D-1); an envelope or an export above it is `ProfileKdfTooLarge` before any KDF runs
     */
    uint32_t kdf_max_kib;
};


/**
 * A UA's versions and what each is for on one chain.
 */
struct ZetherAnonVersions {
    std::vector<ZetherAnonVersion> versions;
    AnonPaymentNotice notice;
    /**
     * the last published version where it is a token's own (ZTX-0004): until a shared one is published after it, whoever is
     * given its key also reads `payNo` in the envelopes of taxed payments on every other token
     */
    std::optional<uint64_t> taxed_envelopes;
};


/**
 * The credits after `handled`, oldest first.
 */
struct ZetherReceivedPage {
    std::vector<ZetherReceived> credits;
    /**
     * what the next call takes as `handled`
     */
    uint64_t handled;
    /**
     * the account's last credit is among them
     */
    bool complete;
    /**
     * the final block they were read at
     */
    uint64_t block;
    /**
     * the nodes that served the read, each by its digest
     */
    std::vector<std::string> sources;
};


/**
 * One taxed payment the account made, as its record and its key say. Amounts are decimal, in shielded units.
 */
struct ZetherTaxSentPayment {
    uint64_t send_counter;
    std::string entry_ref;
    uint8_t tax_class;
    std::string payee;
    std::string tax_account;
    /**
     * `None`: no hidden fee
     */
    std::optional<std::string> fee_payee;
    std::string pay_id;
    std::string net;
    std::string tax;
    std::string hidden_fee;
    /**
     * what the envelopes to the payee and to the tax account hold
     */
    TaxSentReference payee_reference;
    TaxSentReference tax_reference;
    /**
     * the UA of the payment's second auditor, which reads the net; `None`: none
     */
    std::optional<std::string> second_auditor;
};


/**
 * One endpoint of a chain profile's RPC or gateway list (CLI-RPC-0002): `{url, class, label, auth}`; `auth` belongs to this endpoint
 * only and is built by the app from its own secret source.
 */
struct EndpointConfig {
    std::string url;
    Class class_;
    std::optional<std::string> label;
    std::optional<EndpointAuth> auth;
};

namespace uniffi {
struct FfiConverterEvent;
} // namespace uniffi

/**
 * An SDK event (appended only).
 */
struct Event {
    friend uniffi::FfiConverterEvent;
    struct kSeedUnlocked {
        std::string seed;
    };
    struct kSeedLocked {
        std::string seed;
    };
    struct kKeystoreChanged {
        uint64_t rev;
    };
    struct kKeystoreMismatch {
        std::string seed;
    };
    struct kKeystoreRollback {
    };
    struct kHiddenOpsAbandoned {
        uint32_t count;
    };
    /**
     * The subscriber's queue overflowed: `missed` events were dropped for it
     */
    struct kLagged {
        uint64_t missed;
    };
    /**
     * An operation's state changed (spec §13.4, §13.5): every send result after `submit` arrives here, never as its error.
     */
    struct kOpState {
        std::string op;
        OpState state;
    };
    /**
     * A watched token's balance moved at the chain profile's final block (spec §14).
     */
    struct kBalanceChanged {
        std::string account;
        std::string chain;
        std::string token;
    };
    /**
     * A watched account's new history items (spec §8.4), newest first.
     */
    struct kHistoryAdded {
        std::string account;
        std::string chain;
        std::vector<HistoryItem> items;
    };
    /**
     * A scan at a final block found a change of a received note of the pool of `token` (ZAP-0078): `note` by its leaf
     * position, which its `Debug` leaves out (CLI-SDK-0002). Ids and public data alone; none for a hidden set, nor for a delivery that is no note of the account. A
     * scan that reads the pool again from its first record repeats the events of what it finds.
     */
    struct kZetherAnonNoteChanged {
        std::string account;
        std::string chain;
        std::string token;
        ZetherAnonNoteRef note;
        ZetherAnonNoteChange change;
    };
    /**
     * A scan at a final block found a change of a received note of the PQZ pool of `token` (PQP-0117): `note` its identity.
     * Ids and public data alone; none for a hidden set, nor for a delivery that is no note of the account.
     */
    struct kPqzAnonNoteChanged {
        std::string account;
        std::string chain;
        std::string token;
        PqzAnonNoteId note;
        PqzAnonNoteChange change;
    };
    /**
     * Another process changed `sdk.state` (R17): its `rev` now.
     */
    struct kStateChanged {
        uint64_t rev;
    };
    /**
     * user-profiles spec §6, §7.2, §11: an index row or name hint that differs from the profile's envelope; an item, a
     * manifest, an envelope or a generation below its manifest or anchor; an item its manifest lists but whose file is
     * missing. No field: no id, name or path.
     */
    struct kProfileIndexMismatch {
    };
    struct kProfileRollback {
    };
    struct kProfileDamaged {
    };
    /**
     * A keychain item the user profile no longer uses (a platform key dropped by a re-seal) could not be removed; the next
     * protected open removes it (review A-7, plan W7). No field.
     */
    struct kProfileKeychainStale {
    };
    Event(kSeedUnlocked variant): variant(variant) {}
    Event(kSeedLocked variant): variant(variant) {}
    Event(kKeystoreChanged variant): variant(variant) {}
    Event(kKeystoreMismatch variant): variant(variant) {}
    Event(kKeystoreRollback variant): variant(variant) {}
    Event(kHiddenOpsAbandoned variant): variant(variant) {}
    Event(kLagged variant): variant(variant) {}
    Event(kOpState variant): variant(variant) {}
    Event(kBalanceChanged variant): variant(variant) {}
    Event(kHistoryAdded variant): variant(variant) {}
    Event(kZetherAnonNoteChanged variant): variant(variant) {}
    Event(kPqzAnonNoteChanged variant): variant(variant) {}
    Event(kStateChanged variant): variant(variant) {}
    Event(kProfileIndexMismatch variant): variant(variant) {}
    Event(kProfileRollback variant): variant(variant) {}
    Event(kProfileDamaged variant): variant(variant) {}
    Event(kProfileKeychainStale variant): variant(variant) {}

    Event(const Event &other): variant(other.variant) {}
    Event(Event &&other): variant(std::move(other.variant)) {}

    Event &operator=(const Event &other) {
        variant = other.variant;
        return *this;
    }

    Event &operator=(Event &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kSeedUnlocked, kSeedLocked, kKeystoreChanged, kKeystoreMismatch, kKeystoreRollback, kHiddenOpsAbandoned, kLagged, kOpState, kBalanceChanged, kHistoryAdded, kZetherAnonNoteChanged, kPqzAnonNoteChanged, kStateChanged, kProfileIndexMismatch, kProfileRollback, kProfileDamaged, kProfileKeychainStale> &get_variant() const {
        return variant;
    }

private:
    std::variant<kSeedUnlocked, kSeedLocked, kKeystoreChanged, kKeystoreMismatch, kKeystoreRollback, kHiddenOpsAbandoned, kLagged, kOpState, kBalanceChanged, kHistoryAdded, kZetherAnonNoteChanged, kPqzAnonNoteChanged, kStateChanged, kProfileIndexMismatch, kProfileRollback, kProfileDamaged, kProfileKeychainStale> variant;

    Event();
};


/**
 * What the user is shown of an import.
 */
struct PqzAnonViewImport {
    /**
     * the value to compare with the exporting device's
     */
    std::string check;
    /**
     * these bytes were compared here before
     */
    bool confirmed;
    /**
     * a shared or a full key: every version registered on the chain
     */
    std::vector<PqzAnonVersion> versions;
    /**
     * one of them is [`PqzAnonVersionUse::Unconfirmed`]: the handle issues nothing on this chain until a new export
     */
    bool issues_nothing_here;
    /**
     * one version's key: what it issues for; empty: it watches only
     */
    std::vector<AnonDedication> pools;
};


/**
 * One attempt of a withdraw as [`Confidential::pqz_anon_withdraw_state`] shows it.
 */
struct PqzAnonAttempt {
    /**
     * the operation id its `submit` answered
     */
    std::string op;
    /**
     * the contract function: the first spend's, `mtxPoolWithdrawStepB` or `mtxPoolLink`
     */
    std::string entry;
    /**
     * by a chain fact alone: whatever its relayer answers, it may land until its last block
     */
    OpState state;
    /**
     * `0x` + 40 hex; none: a continuation anyone may send
     */
    std::optional<std::string> relayer;
    std::string fee;
    std::optional<uint64_t> valid_until_block;
    /**
     * what its gateway reports of the job, its words: a hint that ends nothing
     */
    std::optional<std::string> job;
    std::optional<std::string> job_reason;
    /**
     * the payout and the change a first spend was confirmed with; none while the wallet that keeps them is not open
     */
    std::optional<std::string> amount;
    std::optional<std::string> change;
};


/**
 * What the user is shown of an export before its bytes are given out (ZAP-0075's view-key row).
 */
struct ZetherAnonViewExport {
    ZetherAnonViewScope scope;
    /**
     * all 32 bytes, which the importing device shows too
     */
    std::string check;
    /**
     * the importing device may issue payment requests; false: it watches alone
     */
    bool issues;
    /**
     * what each registered version is for, a shared or a full key's (none for one version's)
     */
    std::vector<ZetherAnonVersion> versions;
    /**
     * one version's export while it is the last published (ZTX-0004): the key also opens the envelopes of taxed payments to
     * this UA on every other token, until another version is published after it
     */
    bool taxed_envelopes;
};


/**
 * What the user is shown of an import.
 */
struct ZetherAnonViewImport {
    /**
     * the value to compare with the exporting device's
     */
    std::string check;
    bool issues;
    /**
     * a shared or a full key's versions; with one `Unconfirmed` the handle issues nothing until a new export
     */
    std::vector<ZetherAnonVersion> versions;
    /**
     * those of them whose registered key is not of this key's root: another seed of the same UA (an `msig`'s) made it, and no
     * envelope sent under it opens here
     */
    std::vector<uint64_t> outside;
    /**
     * the key is the pool key of the set it is imported beside
     */
    bool own_seed;
};


/**
 * The entries from `from` to `next`, each payment once: two entries are two payments, whatever reference they carry.
 */
struct ZetherSecondAuditorList {
    std::string chain_uid;
    std::string token;
    std::vector<ZetherSecondAuditorEntry> entries;
    /**
     * positions whose reference names no entry of this list at this position: told, never counted
     */
    std::vector<uint64_t> refused;
    /**
     * what the next call takes as `from`
     */
    uint64_t next;
    bool complete;
    /**
     * the final block all of it was read at, and the nodes that served it
     */
    uint64_t block;
    std::string block_hash;
    std::vector<std::string> sources;
};


/**
 * One balance entry as its recorded auditor reads it.
 */
struct PqzAuditRead {
    std::string entry_ref;
    std::string from_ua;
    uint64_t send_counter;
    PqzAuditEntry entry;
    /**
     * the auditor the entry records, which is this key's UA, the epoch it was the token's in and the version of its key
     */
    std::string auditor;
    uint64_t auditor_epoch;
    uint64_t key_version;
    std::vector<PqzAuditLeg> legs;
    /**
     * of a payment with tax alone
     */
    std::optional<PqzAuditTax> tax;
    /**
     * what the key this read used is exposed to, where the caller had to accept it
     */
    std::optional<std::string> key_exposure;
    /**
     * the final block all of it was read at
     */
    uint64_t block;
    std::string block_hash;
};

namespace uniffi {
struct FfiConverterZetherTaxPay;
} // namespace uniffi

/**
 * What is paid.
 */
struct ZetherTaxPay {
    friend uniffi::FfiConverterZetherTaxPay;
    /**
     * the caller's own amounts, in shielded units (decimal), in tax class `class`
     */
    struct kAmounts {
        std::string payee;
        std::string net;
        std::string tax;
        uint8_t class_;
    };
    /**
     * a seller's invoice and what the buyer chose of it
     */
    struct kInvoice {
        IssuedInvoice invoice;
        InvoiceChoice choice;
    };
    ZetherTaxPay(kAmounts variant): variant(variant) {}
    ZetherTaxPay(kInvoice variant): variant(variant) {}

    ZetherTaxPay(const ZetherTaxPay &other): variant(other.variant) {}
    ZetherTaxPay(ZetherTaxPay &&other): variant(std::move(other.variant)) {}

    ZetherTaxPay &operator=(const ZetherTaxPay &other) {
        variant = other.variant;
        return *this;
    }

    ZetherTaxPay &operator=(ZetherTaxPay &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kAmounts, kInvoice> &get_variant() const {
        return variant;
    }

private:
    std::variant<kAmounts, kInvoice> variant;

    ZetherTaxPay();
};


struct ProfileSettings {
    uint64_t rev;
    ChainSettingsMap chains;
    Caps caps;
    std::optional<std::string> default_chain;
    std::optional<uint64_t> idle_lock_s;
    bool clipboard;
    std::vector<CredentialRef> credentials;
};


/**
 * A deposit at its number.
 */
struct PqzAnonAuditDeposit {
    uint64_t deposit_no;
    /**
     * `0x` + 64 hex
     */
    std::string depositor;
    /**
     * none: in the sink still
     */
    std::optional<uint32_t> leaf_index;
    bool excluded;
    /**
     * the reference its exclusion was made with; `None`: not excluded
     */
    std::optional<std::string> exclude_ref;
    PqzAnonAuditAmount amount;
};

namespace uniffi {
struct FfiConverterFamilyParams;
} // namespace uniffi

/**
 * A family's own chain profile data (spec §8.7 rule 2; decisions CLI-SDK-0015's Changes of 2026-11-21).
 */
struct FamilyParams {
    friend uniffi::FfiConverterFamilyParams;
    /**
     * Cosmos: the chain id the endpoints' `node_info` must name, the REST gateways with their policy (the chain profile's `rpc`
     * are the CometBFT endpoints), the native denom, the bech32 prefix of the chain's addresses, and the chain's identity: the
     * hash of its first block (`genesis`, 64 hex digits as CometBFT writes it, either case, no `0x`) at `initial_height` (1 or
     * more; not 1 on a chain restarted from an exported genesis), from which `chain_uid` is derived (NET-ALL-0022, checked at
     * `Sdk::open`) and which both lists' endpoints must serve at that height where they serve it
     */
    struct kCosmos {
        std::string chain_id;
        std::vector<EndpointConfig> rest;
        Policy rest_policy;
        std::string denom;
        std::string prefix;
        std::string genesis;
        uint64_t initial_height;
    };
    /**
     * Aptos: the chain id ledger info must name (`aptos_framework::chain_id`, 1 to 255; the identity an Aptos node answers,
     * its one byte the identity `chain_uid` is derived from, NET-ALL-0022, checked at `Sdk::open`) and the `scaas` package's
     * address, whose view `meta::account_of(owner)` gives the Account an owner's tokens are in (NET-APT-0005), as `0x` + 64
     * lowercase hex (AIP-40's long form)
     */
    struct kAptos {
        uint8_t chain_id;
        std::string package;
    };
    /**
     * Solana: the `scaas` program's id (base58 of 32 bytes), under which an owner's SCaaS Account is the `["acct", owner]`
     * program address (`ua-rs` `families::solana`), and the cluster's identity, its genesis hash (`getGenesisHash`, base58 of
     * 32 bytes), from which `chain_uid` is derived (NET-ALL-0022, checked at `Sdk::open`)
     */
    struct kSolana {
        std::string program;
        std::string genesis;
    };
    /**
     * Soroban: the network passphrase its RPC endpoints name (`getNetwork`; its SHA-256, the network id, is the identity
     * `chain_uid` is derived from, NET-ALL-0022, checked at `Sdk::open`) and the XLM SAC contract (`C…`), pinned, whose balance
     * entry is a `C…` holder's native XLM (never derived here)
     */
    struct kSoroban {
        std::string passphrase;
        std::string xlm_sac;
    };
    /**
     * NEAR: the network's genesis hash (`status` → `genesis_hash`, base58 of 32 bytes), the identity its endpoints name and
     * `chain_uid` is derived from (NET-ALL-0022, checked at `Sdk::open`)
     */
    struct kNear {
        std::string genesis;
    };
    /**
     * Algorand: the network's genesis hash (`/v2/transactions/params` → `genesis-hash`, base64 of 32 bytes), the identity its
     * endpoints name and `chain_uid` is derived from (NET-ALL-0022, checked at `Sdk::open`)
     */
    struct kAlgorand {
        std::string genesis;
    };
    /**
     * Sui: the GraphQL endpoints the reads go to, with their policy (public fullnodes refuse JSON-RPC, docs/networks/sui.md
     * §14; the chain profile's `rpc` are the JSON-RPC endpoints), and the network's identity, its genesis checkpoint's digest
     * (`genesis_checkpoint`, base58 of 32 bytes), which each endpoint's `chainIdentifier` must answer and from which
     * `chain_uid` is derived (NET-ALL-0022, checked at `Sdk::open`)
     */
    struct kSui {
        std::vector<EndpointConfig> graphql;
        Policy graphql_policy;
        std::string genesis_checkpoint;
    };
    /**
     * GRAM (TON): the network's identity, its masterchain zero state's root hash and file hash (`zero_state_root`,
     * `zero_state_file`, base64 of 32 bytes each, as GRAM's configuration and TON Center v2 `getMasterchainInfo` → `init`
     * write them), from which `chain_uid` is derived (NET-ALL-0022, checked at `Sdk::open`) and which an endpoint serving that
     * read must answer
     */
    struct kTon {
        std::string zero_state_root;
        std::string zero_state_file;
    };
    /**
     * Polkadot Hub's Substrate side on its EVM chain profile (decisions CLI-SDK-0032's Change of 2026-11-22, plan T32's read part): the
     * Substrate JSON-RPC endpoints with their policy, each named by `genesis` (`0x` + 64 hex, `chain_getBlockHash(0)`), and the
     * SS58 prefix of the chain's addresses (0 to 16,383, not 46 or 47); `balances` of an SS58 id reads its `System.Account`
     * there. The same params serve the relay chain's Substrate side
     */
    struct kSubstrate {
        std::vector<EndpointConfig> rpc;
        Policy rpc_policy;
        std::string genesis;
        uint16_t ss58_prefix;
    };
    FamilyParams(kCosmos variant): variant(variant) {}
    FamilyParams(kAptos variant): variant(variant) {}
    FamilyParams(kSolana variant): variant(variant) {}
    FamilyParams(kSoroban variant): variant(variant) {}
    FamilyParams(kNear variant): variant(variant) {}
    FamilyParams(kAlgorand variant): variant(variant) {}
    FamilyParams(kSui variant): variant(variant) {}
    FamilyParams(kTon variant): variant(variant) {}
    FamilyParams(kSubstrate variant): variant(variant) {}

    FamilyParams(const FamilyParams &other): variant(other.variant) {}
    FamilyParams(FamilyParams &&other): variant(std::move(other.variant)) {}

    FamilyParams &operator=(const FamilyParams &other) {
        variant = other.variant;
        return *this;
    }

    FamilyParams &operator=(FamilyParams &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kCosmos, kAptos, kSolana, kSoroban, kNear, kAlgorand, kSui, kTon, kSubstrate> &get_variant() const {
        return variant;
    }

private:
    std::variant<kCosmos, kAptos, kSolana, kSoroban, kNear, kAlgorand, kSui, kTon, kSubstrate> variant;

    FamilyParams();
};


/**
 * The release data of the Zether pool's proofs (ZAP-0078's Change of 2026-12-09 (b)).
 */
struct ZetherPoolRelease {
    /**
     * where the release's transcript file is, each URL the whole file's own: the first that serves it with the hash below
     */
    std::vector<EndpointConfig> transcript;
    /**
     * `POOL_TRANSCRIPT_SHA256`, `0x` + 64 hex
     */
    std::string transcript_sha256;
    /**
     * the set of `validUntilBlock` offsets of a withdraw on this chain, in blocks (ZAP-0052); `None`:
     * `Limits::pool_valid_blocks`
     */
    std::optional<std::vector<uint64_t>> valid_blocks = std::nullopt;
};

namespace uniffi {
struct FfiConverterPqzTaxPay;
} // namespace uniffi

/**
 * What is paid.
 */
struct PqzTaxPay {
    friend uniffi::FfiConverterPqzTaxPay;
    /**
     * the caller's own amounts, in shielded units (decimal), in tax class `class`
     */
    struct kAmounts {
        std::string payee;
        std::string net;
        std::string tax;
        uint8_t class_;
    };
    /**
     * a seller's invoice and what the buyer chose of it
     */
    struct kInvoice {
        IssuedInvoice invoice;
        InvoiceChoice choice;
    };
    PqzTaxPay(kAmounts variant): variant(variant) {}
    PqzTaxPay(kInvoice variant): variant(variant) {}

    PqzTaxPay(const PqzTaxPay &other): variant(other.variant) {}
    PqzTaxPay(PqzTaxPay &&other): variant(std::move(other.variant)) {}

    PqzTaxPay &operator=(const PqzTaxPay &other) {
        variant = other.variant;
        return *this;
    }

    PqzTaxPay &operator=(PqzTaxPay &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kAmounts, kInvoice> &get_variant() const {
        return variant;
    }

private:
    std::variant<kAmounts, kInvoice> variant;

    PqzTaxPay();
};


/**
 * The taxed payments between `from` and `next`, a payment from the pool not among them.
 */
struct PqzTaxSent {
    std::vector<PqzTaxSentPayment> payments;
    /**
     * counters whose words do not hold together, or that this holder's key did not make: named, never a value
     */
    std::vector<uint64_t> refused;
    /**
     * what the next call takes as `from`
     */
    uint64_t next;
    /**
     * the holder's last counter is read
     */
    bool complete;
    /**
     * the final block all of it was read at
     */
    uint64_t block;
    std::string block_hash;
};


/**
 * A spend at its position in `poolSpends`.
 */
struct ZetherAnonAuditSpend {
    uint64_t position;
    std::string nf;
    /**
     * 1 a withdraw, 2 a ragequit, 3 a withdraw of a hidden amount, 4 a taxed payment; 5 and 6 are 3 and 4 with a second auditor
     */
    uint8_t kind;
    /**
     * the token fee, decimal
     */
    std::string fee;
    ZetherAnonAuditAmount payout;
    ZetherAnonAuditLink link;
};


/**
 * A deposit at its position in `poolDeposits`.
 */
struct ZetherAnonAuditDeposit {
    uint64_t position;
    std::string label;
    std::string depositor;
    uint64_t leaf_index;
    bool excluded;
    /**
     * the reference its exclusion was made with; `None`: not excluded
     */
    std::optional<std::string> exclude_ref;
    ZetherAnonAuditAmount amount;
};


/**
 * A withdraw over all its attempts (ZAP-0077 "When an operation ends").
 */
struct ZetherAnonWithdrawState {
    std::string group;
    OpState state;
    /**
     * in the order they were made
     */
    std::vector<ZetherAnonAttempt> attempts;
    /**
     * the attempts the landed record matches in every public field; more than one: the state does not say which relayer was
     * paid
     */
    std::vector<std::string> landed;
    /**
     * the record names who was paid: a hidden payout's alone does
     */
    bool payout_proven;
    /**
     * the landed record's delivery is this change payee's
     */
    bool change_proven;
    /**
     * a job of it read `dead`: nothing more is built for it, a new withdraw is a new call (ZAP-0060)
     */
    bool dead;
};


/**
 * One signer of a PQZ verifier, the verifier itself or a member of its `msig`, and the caps its operator tells (VS-0004, VS-0005).
 */
struct PqzSignerConfig {
    /**
     * `0x` + 64 hex
     */
    std::string ua;
    /**
     * asked first, in order with failover, each known to a row by its label (else a hash of its URL)
     */
    std::vector<EndpointConfig> endpoints;
    /**
     * where the request is put when no endpoint took it; with none of either the signer has no path. A store sees the whole request
     */
    std::vector<PqzStoreConfig> stores = {};
    /**
     * the longest signature it takes, in bytes; `None`: 7,856, the least any signer sets
     */
    std::optional<uint32_t> sig_max = std::nullopt;
    /**
     * the longest a request of it lives, in seconds; `None`: 600
     */
    std::optional<uint64_t> request_max_secs = std::nullopt;
    /**
     * the longest a verdict of it is valid, in seconds; `None`: 300
     */
    std::optional<uint64_t> valid_max_secs = std::nullopt;
};


/**
 * A spend, in the order of the pool's log.
 */
struct PqzAnonAuditSpend {
    /**
     * its nullifier's hash, `0x` + 64 hex
     */
    std::string nullifier_key;
    /**
     * 1 a withdraw, 2 a ragequit, 3 a withdraw in two steps; with a second auditor 4 a withdraw in two steps, 5 a hidden withdraw in one
     */
    uint8_t kind;
    /**
     * who is paid, `0x` + 64 hex; none: a ragequit, which pays its depositor
     */
    std::optional<std::string> recipient;
    /**
     * the token fee, decimal
     */
    std::string fee;
    PqzAnonAuditAmount amount;
    PqzAnonAuditLink link;
    /**
     * the second auditor the payer named, `0x` + 64 hex: of kinds 4 and 5, from the first step on
     */
    std::optional<std::string> second_auditor;
    /**
     * whether that second auditor can read the payment: of a hidden payout on a token with the opening, by this auditor's own read. `Some(false)`:
     * to it the payment did not happen. `None`: not known here, as of a first step or where this auditor reads nothing
     */
    std::optional<bool> second_reads;
    /**
     * the reference named beside it, `0x` + 64 hex; none: no second auditor, or the payer gave no reference
     */
    std::optional<std::string> pay_id;
};


/**
 * The sponsored registration's blob (spec §7.1; owner 2026-11-19, R2): public data only, every field named. Its text form is
 * clientkeys' `registrationBlob` (`smartcontracts/vectors/ua/registration_blobs.json`).
 */
struct RegistrationBlob {
    uint32_t v;
    std::string ua;
    uint16_t kind;
    RegisterArgs args;
    std::optional<KemRecord> kem;
};


/**
 * What a taxed payment comes to before anything of it is proven.
 */
struct PqzTaxReview {
    /**
     * its figures against the chain's limits: `None` where it fits, or where the chain has no measured gas of its form
     */
    std::optional<TaxFit> fit;
    /**
     * what to be wary of: `warning.live`, the operations of this payment that may still land, each with its deadline (unix
     * seconds) and nothing built of it before; `warning.record`, what an operation of it was built from was lost;
     * `warning.paid`, what was handed back of `paid`
     */
    std::vector<ReviewField> warnings;
    /**
     * the operations by which this payment, or another under its reference, was paid or may be, where one of them was not handed
     * back in `paid_confirmed`: the prepare is `PayIdPaid` until all are, and `fit` says nothing yet. Beside a landed one, each
     * operation of this payment whose own nonce another call spent is here too. What was pruned of a payment is here by the
     * payment's own name
     */
    std::vector<std::string> paid;
    /**
     * of a payment with a second auditor: everything it will do, for the person to confirm; `None` beside `fit` or `paid`
     */
    std::optional<PqzSecondReview> second = std::nullopt;
};


/**
 * The taxed payments between `from` and `next`, a payment from the pool not among them.
 */
struct ZetherTaxSent {
    std::vector<ZetherTaxSentPayment> payments;
    /**
     * counters whose words do not hold together, or whose amounts are above the bound: named, never a value
     */
    std::vector<uint64_t> refused;
    /**
     * what the next call takes as `from`
     */
    uint64_t next;
    /**
     * the account's last counter is read
     */
    bool complete;
    /**
     * the final block all of it was read at
     */
    uint64_t block;
    std::string block_hash;
};


/**
 * A withdraw over all its attempts (PQP-0116 "When an operation ends").
 */
struct PqzAnonWithdrawState {
    std::string group;
    /**
     * the first spend's until it landed: what may still land, else how the last one ended. Then `Landed` only once each transaction it
     * owes has landed by an operation of this install ([`Confidential::pqz_anon_withdraw_owed`] says it by the chain's records); before
     * that its last attempt's, `InFlight` where none can land
     */
    OpState state;
    /**
     * the contract functions still owed after a first spend that landed: `mtxPoolWithdrawStepB`, `mtxPoolLink`
     */
    std::vector<std::string> owes;
    std::vector<PqzAnonAttempt> attempts;
    /**
     * a job of it read `dead`: no further first spend is built for it, a new withdraw is a new call
     */
    bool dead;
};


/**
 * One credit of the UA.
 */
struct PqzReceived {
    uint64_t key_version;
    uint64_t index;
    /**
     * the block it was credited in
     */
    uint64_t block;
    /**
     * decimal, in shielded units, of the UA's own leg; `None`: not read, never 0
     */
    std::optional<std::string> amount;
    std::optional<PqzUnread> unread;
    PqzReceivedFrom from;
    /**
     * the second auditor the payment names; `None`: none
     */
    std::optional<PqzSecondAuditorOf> second_auditor;
};


/**
 * The taxed credits between `handled` and the last one read.
 */
struct ZetherTaxCredits {
    std::vector<ZetherTaxReceived> credits;
    /**
     * credits whose words do not hold together, or that are above the bound: named, never a value
     */
    std::vector<uint64_t> refused;
    /**
     * what the next call takes as `handled`
     */
    uint64_t handled;
    /**
     * the account's last credit is among them
     */
    bool complete;
    /**
     * the final block they were read at
     */
    uint64_t block;
    /**
     * the nodes that served the read, each by its digest
     */
    std::vector<std::string> sources;
};

namespace uniffi {
struct FfiConverterZetherAnonCustodyRecord;
} // namespace uniffi

/**
 * A record of the `msig` a member attests, by its named fields; its form is its role: 1 a deposit, 2 a payment KEM version,
 * 3 a published request. The `msig`, the family and, of a request, the chain and the token are the call's own.
 */
struct ZetherAnonCustodyRecord {
    friend uniffi::FfiConverterZetherAnonCustodyRecord;
    struct kDeposit {
        ZetherAnonCustodyDeposit deposit;
    };
    struct kKemVersion {
        uint64_t version;
        std::string kem_pk;
        std::string kem_pk_hash;
    };
    struct kRequest {
        uint32_t seq;
        uint64_t kem_version;
        /**
         * the record's own word: the key's hash, or zero
         */
        std::string kem_pk_hash;
        uint32_t k;
        std::string a_k;
    };
    ZetherAnonCustodyRecord(kDeposit variant): variant(variant) {}
    ZetherAnonCustodyRecord(kKemVersion variant): variant(variant) {}
    ZetherAnonCustodyRecord(kRequest variant): variant(variant) {}

    ZetherAnonCustodyRecord(const ZetherAnonCustodyRecord &other): variant(other.variant) {}
    ZetherAnonCustodyRecord(ZetherAnonCustodyRecord &&other): variant(std::move(other.variant)) {}

    ZetherAnonCustodyRecord &operator=(const ZetherAnonCustodyRecord &other) {
        variant = other.variant;
        return *this;
    }

    ZetherAnonCustodyRecord &operator=(ZetherAnonCustodyRecord &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kDeposit, kKemVersion, kRequest> &get_variant() const {
        return variant;
    }

private:
    std::variant<kDeposit, kKemVersion, kRequest> variant;

    ZetherAnonCustodyRecord();
};


/**
 * A spend on a note's line.
 */
struct PqzAnonSpend {
    /**
     * the chain's, `0x` + 128 hex
     */
    std::string nullifier;
    PqzAnonAmount amount;
    /**
     * the payout is hidden
     */
    bool hidden;
    std::optional<PqzAnonOwes> owes;
    /**
     * a payment with tax: whom it paid and what
     */
    std::optional<PqzAnonTaxPaid> tax;
};


/**
 * The taxed payments to a seller among the credits of one call ([`super::Confidential::pqz_received`]'s place and bound).
 */
struct PqzTaxReceivedPage {
    std::vector<TaxReceived> received;
    /**
     * the place the next call goes on from
     */
    uint64_t key_version;
    uint64_t handled;
    /**
     * the last credit of the last key version was looked at
     */
    bool complete;
    /**
     * the final block they were read at
     */
    uint64_t block;
    /**
     * the nodes that served the read, each by its digest
     */
    std::vector<std::string> sources;
};


/**
 * A taxed payment made from a note of these lines.
 */
struct ZetherAnonTaxPayment {
    /**
     * the line it was paid from
     */
    uint64_t root;
    std::string nf;
    /**
     * the net, the tax and the hidden fee together
     */
    ZetherAnonAmount total;
    /**
     * the public fee
     */
    std::string fee;
    /**
     * `None`: a note found after its spend was read (ZPX-0012); [`super::Confidential::zether_anon_replay`] recovers it
     */
    std::optional<ZetherAnonTaxDetail> detail;
};


/**
 * An invoice as its carrier says it.
 */
struct CarriedInvoice {
    IssuedInvoice invoice;
    InvoiceSignature signature;
    /**
     * it came as a chat's payment request. The chat's sender is not the invoice's signer
     */
    bool from_chat;
};

namespace uniffi {
struct FfiConverterKeyRef;
} // namespace uniffi

/**
 * A key the SDK signs with, by reference (spec §5): the seed's open wallet holds it, or, for [`KeyRef::Key`], the platform's
 * authenticator (a passkey or a secure-element key, a row of the seed: owner 2026-11-19, S1).
 */
struct KeyRef {
    friend uniffi::FfiConverterKeyRef;
    struct kUa {
        std::string seed;
        uint16_t kind;
        uint32_t account;
        uint32_t index;
    };
    struct kNative {
        std::string seed;
        /**
         * a `scaas-ua` network name (`evm` for a payer)
         */
        std::string network;
        uint32_t index;
    };
    /**
     * an imported classical key (spec §6.7, `vault.import_key`): the seed's vault `native-import:<network>:<index>`
     */
    struct kImported {
        std::string seed;
        std::string network;
        uint32_t index;
    };
    /**
     * the stored key row `id` of seed `seed` (`AccountRow::Key`: a passkey `webauthn-p256` with its credential id, a
     * secure-element `p256` key with its handle), signing through the `Authenticator` (`external`)
     */
    struct kKey {
        std::string seed;
        std::string id;
    };
    /**
     * the `msig` UA `ua` (`0x` + 64 hex) of the chain profile's registry, signing by the member slots named (CTR-UA-0009, CTR-UA-0038),
     * each slot's key one this SDK holds; a minimal set of enabled and accepted slots of its current structure (CTR-UA-0007,
     * CTR-UA-0037, CTR-UA-0044). A slot's key is never an `Msig` itself (`Argument`).
     */
    struct kMsig {
        std::string ua;
        std::vector<MsigSlot> slots;
    };
    /**
     * a `bls12381-multi` (`0x0121`) group (plan Task 17): the seed's member key `ua_key(0x0121, account, index)` (EIP-2333:
     * index 0) and the group's key data `d` (`0x` hex, spec 2026-11-19-bls12381-multi §2); the signer's id is the group's
     * UA, its signature the members' aggregate ([`Op::submit_bls_multi`])
     */
    struct kBlsMulti {
        std::string seed;
        uint32_t account;
        uint32_t index;
        std::string key_data;
    };
    /**
     * an operation another party signed and handed off (`Op::import_signed`, spec §27.5 (c)): its signer's subject id (`0x`
     * hex); nothing in this SDK signs for it
     */
    struct kSigned {
        std::string signer;
    };
    KeyRef(kUa variant): variant(variant) {}
    KeyRef(kNative variant): variant(variant) {}
    KeyRef(kImported variant): variant(variant) {}
    KeyRef(kKey variant): variant(variant) {}
    KeyRef(kMsig variant): variant(variant) {}
    KeyRef(kBlsMulti variant): variant(variant) {}
    KeyRef(kSigned variant): variant(variant) {}

    KeyRef(const KeyRef &other): variant(other.variant) {}
    KeyRef(KeyRef &&other): variant(std::move(other.variant)) {}

    KeyRef &operator=(const KeyRef &other) {
        variant = other.variant;
        return *this;
    }

    KeyRef &operator=(KeyRef &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kUa, kNative, kImported, kKey, kMsig, kBlsMulti, kSigned> &get_variant() const {
        return variant;
    }

private:
    std::variant<kUa, kNative, kImported, kKey, kMsig, kBlsMulti, kSigned> variant;

    KeyRef();
};


/**
 * A gas table file (spec §13.3, the gas table format): `{format: "scaas.gas-table", v: 2, name, family, assumptions, base,
 * verify}`, each base row `{entry, kind, fresh, gas, measured, source, calldata_gas?, per_byte?: {input, gas, source, regular?, measured_max?},
 * save?: {gas, measured, source}, fee_extra?: {gas, measured, source}, ua_extra?: {gas, measured, source}, item?,
 * per_item?: {gas, base_count, source, regular?}, stand_in?, regular?: {gas, measured, source}}`, each verify row
 * `{signer, gas, measured, source, sig_bytes, margin?, item?, per_item?, stand_in?, registry?, path?, depth?, write?}` (the
 * line's columns, [`GasLine`]), read by [`GasTable::parse`]. One format for the chain's measured rows, a module's table
 * and the SDK's reference table.
 */
struct GasTable {
    /**
     * a module's name, `reference`, or the chain key of a chain's measured rows
     */
    std::string name;
    /**
     * `evm` (the only family with a table today)
     */
    std::string family;
    GasRows rows;
};


/**
 * `UAPayeeFee` (CTR-MTX-0086): the payee's co-signature of its fee over the payment it expects; signed by the payee.
 */
struct PayeeFee {
    KeyRef signer;
    std::string chain;
    std::string token;
    Payment payment;
    PayMeta meta;
    PayerAuth payer_auth;
    std::string fee;
    std::string fee_recipient;
    uint64_t valid_until;
};


/**
 * The rescue vault's signature request: the vault's admin key (a native EVM key) and the operation.
 */
struct RescueVault {
    KeyRef signer;
    std::string vault;
    RescueOp op;
};


/**
 * A PQZ balance read (spec §9.2, §9.4): the account of the UA key `signer` (a PQZ-capable kind, `KeyRef::Ua`) at key
 * version `key_version`, whose PQZ key is the wallet's of the same account, index and version (spec §7), of the class the token
 * reads (CTR-PQZ-0037).
 */
struct PqzBalanceRequest {
    KeyRef signer;
    std::string chain;
    /**
     * the token, `0x` + 40 hex
     */
    std::string token;
    uint64_t key_version;
    /**
     * the holder's word on the exposure of its key of `token`, on a token of its own key without the opening alone: what it holds there
     * is decrypted under that key. Shown to the holder before; none: not given
     */
    std::optional<AcceptPqzTokenKeyExposure> accept_token_key_exposure = std::nullopt;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UACancelNonce
 */
struct UaCancelNonce {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string lane;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


struct UnwrapLeg {
    KeyRef signer;
    std::string chain;
    /**
     * the contract (`0x` + 40 hex): a token, or a mandate wallet
     */
    std::string contract;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string underlying;
    std::string wrapped;
    std::string recipient;
    std::string min_out;
    Envelope envelope;
};

namespace uniffi {
struct FfiConverterInvoiceSigner;
} // namespace uniffi

/**
 * The payee's own key, by its family.
 */
struct InvoiceSigner {
    friend uniffi::FfiConverterInvoiceSigner;
    /**
     * the Zether key of an account
     */
    struct kZether {
        std::string seed;
        uint32_t account;
    };
    /**
     * a PQZ holder's UA key
     */
    struct kHolder {
        KeyRef key;
    };
    InvoiceSigner(kZether variant): variant(variant) {}
    InvoiceSigner(kHolder variant): variant(variant) {}

    InvoiceSigner(const InvoiceSigner &other): variant(other.variant) {}
    InvoiceSigner(InvoiceSigner &&other): variant(std::move(other.variant)) {}

    InvoiceSigner &operator=(const InvoiceSigner &other) {
        variant = other.variant;
        return *this;
    }

    InvoiceSigner &operator=(InvoiceSigner &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kZether, kHolder> &get_variant() const {
        return variant;
    }

private:
    std::variant<kZether, kHolder> variant;

    InvoiceSigner();
};


/**
 * The holder's own roll-over on a token with the opening (`mtxRollOverSigned`, CTR-PQZ-0041): the first `n` credits past the
 * account's `rolled` (0: none), at key version `key_version`.
 */
struct PqzOwnerRollOver {
    /**
     * the UA's key (`KeyRef::Ua`), the one that signs
     */
    KeyRef signer;
    std::string chain;
    std::string token;
    uint64_t key_version;
    uint64_t n;
    uint64_t valid_until_block;
};


/**
 * A liquidity order (`LiquidityOrder`, CTR-DEX-0030; dex-liquidity spec §4.2), signed in its DEX's domain.
 */
struct LiquidityOrder {
    KeyRef signer;
    std::string chain;
    /**
     * a DEX of the chain profile's list with its liquidity mark
     */
    std::string dex;
    std::vector<LiquidityToken> inputs;
    std::vector<LiquidityToken> outputs;
    std::optional<std::string> position_manager;
    std::optional<std::string> position_reader;
    std::string position_in;
    /**
     * `0x` + 64 hex; `None`: no position received
     */
    std::optional<std::string> position_pool;
    int32_t tick_lower;
    int32_t tick_upper;
    std::string min_liquidity;
    /**
     * a 32-byte id; `None`: the signer
     */
    std::optional<std::string> recipient;
    std::string fee;
    std::string relayer;
    uint8_t flags;
    std::string batch;
    /**
     * the order's nonce (the planner's; no lane is read)
     */
    std::string nonce;
    uint64_t valid_until;
    /**
     * tokens the plan counts beside its inputs and outputs (at most eight)
     */
    std::vector<std::string> extra_tokens;
    /**
     * a partial withdraw or fee collect (it must receive the position back)
     */
    bool partial;
};


/**
 * `prepare_msig_register`: the `msig` `structure` registered on `chain` (`registerMsig`), its `pop` signed by `slots` (a
 * minimal set, CTR-UA-0007; none: an empty `pop`, a classical-dominant `msig`'s), sent by `payer`.
 */
struct MsigRegister {
    std::string chain;
    MsigStructureArgs structure;
    std::vector<MsigSlot> slots;
    KeyRef payer;
};


/**
 * `zether_anon_ragequit`: the label's depositor takes a note of its own back to the account the deposit came from.
 */
struct ZetherAnonRagequit {
    /**
     * the pool, the UA whose note it is and how it is scanned
     */
    ZetherAnonScanRequest scan;
    /**
     * that UA's key: a UA's, a native EVM one or, for a hidden deposit, the Zether account's
     */
    KeyRef key;
    ZetherAnonNoteRef note;
    /**
     * the note's value the person confirmed
     */
    std::string value;
    /**
     * the user's own native account sends it in place of a gateway, by its address (ZAP-0059 "The own account"): no gateway is
     * asked, and `submit` takes that account's path alone
     */
    std::optional<std::string> own_account;
    uint64_t valid_until_block;
};


/**
 * `UAPqzUnshield`: `amount` out of the holder's account to `recipient` (a 32-byte id: a padded address or a registered UA).
 */
struct PqzUnshield {
    KeyRef signer;
    std::string chain;
    std::string token;
    std::string batch;
    uint64_t key_version;
    std::string recipient;
    std::string amount;
    uint64_t valid_until_block;
    Envelope envelope;
    /**
     * the holder's word on the exposure of its key of `token`, on a token of its own key without the opening alone: what it holds there
     * is decrypted under that key. Shown to the holder before; none: not given
     */
    std::optional<AcceptPqzTokenKeyExposure> accept_token_key_exposure = std::nullopt;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UARevokeOrder
 */
struct UaRevokeOrder {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string record_id;
    std::string reason_ref;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetClassKindEnabled
 */
struct UaSetClassKindEnabled {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string contract_class;
    std::string kind;
    bool on;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * What one receive call is asked for.
 */
struct AnonReceiveRequest {
    /**
     * the open set whose pool keys receive
     */
    std::string seed;
    /**
     * the UA's own key: it names the UA and signs its registry records
     */
    KeyRef key;
    std::string chain;
    /**
     * the token, `0x` + 40 hex
     */
    std::string token;
    /**
     * the payment KEM version (1: the shared one)
     */
    uint64_t version;
    /**
     * the request's index; none: one above every index of the version issued here or used by a scanned note (a PQZ pool's also
     * above every one the UA published)
     */
    std::optional<uint32_t> k;
    /**
     * dedicates `version` to `token`. Each entry is another chain's token the version is dedicated to as well, chosen by the
     * user (one key on every chain links them; ZAP-0087); empty: this token alone, the only form a PQZ pool takes
     * (PQP-0126). None: no new dedication
     */
    std::optional<std::vector<AnonDedication>> dedicate;
    /**
     * a published request that names no key (`kemPkHash` zero): a payment made on it can be undeliverable (ZAP-0054)
     */
    bool unnamed_key;
    /**
     * a late dedication without the republication of the token's request: payers by UA then keep the old version
     */
    bool no_republication;
    /**
     * the native payer of the registry writes (no gateway takes them); none: `SubmitPathNone` once one is due
     */
    std::optional<KeyRef> payer;
    /**
     * an off-chain request that offers a payout to the UA's PQZ account, amounts hidden: its current keys go with it
     * (PQP-0092). A PQZ pool's alone: `Argument` on another, and on a published request
     */
    bool hidden_payout;
};


/**
 * The received payments of `signer`'s UA on `token` to list, from a place on.
 */
struct PqzReceivedRequest {
    /**
     * the UA's key (`KeyRef::Ua`)
     */
    KeyRef signer;
    std::string chain;
    /**
     * `0x` + 40 hex
     */
    std::string token;
    /**
     * the place to go on from: the key version, and how many of its credits are handled; 0 and 0: the first
     */
    uint64_t key_version;
    uint64_t handled;
    /**
     * how many payers of a shield slot to read, at most 256
     */
    uint32_t payers;
    /**
     * the holder's word on the exposure of its key of `token`, on a token of its own key without the opening alone: what it holds there
     * is decrypted under that key. Shown to the holder before; none: not given
     */
    std::optional<AcceptPqzTokenKeyExposure> accept_token_key_exposure = std::nullopt;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetAllowed
 */
struct UaSetAllowed {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::vector<std::string> accounts;
    bool on;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A seller's invoice to make on a PQZ token with tax classes.
 */
struct PqzTaxInvoiceRequest {
    /**
     * the seller's own UA key, whose UA is the payee
     */
    KeyRef signer;
    std::string chain;
    std::string token;
    /**
     * the price before tax, decimal public base units; `None`: the buyer's word
     */
    std::optional<std::string> amount;
    /**
     * the tax as a rate or as an amount beside a price, or neither
     */
    std::optional<uint32_t> tax_rate_ppm;
    std::optional<std::string> tax_amount;
    /**
     * the seller's `payNo`, `0x` + 64 hex, committed to with a fresh salt; `None`: no reference
     */
    std::optional<std::string> pay_no;
    std::optional<std::string> payer;
    /**
     * unix seconds
     */
    std::optional<uint64_t> valid_until;
    /**
     * sign it with `signer`, the key that also spends
     */
    bool sign;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAPublishTokenEnv
 */
struct UaPublishTokenEnv {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string kind;
    std::string env_version;
    std::string env;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * `accept_membership` (CTR-UA-0037): slot `slot` of the `msig` `ua` accepts on `chain`, sent by `payer`.
 */
struct AcceptMembership {
    std::string chain;
    std::string ua;
    MsigSlot slot;
    KeyRef payer;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetConfMinAmt
 */
struct UaSetConfMinAmt {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string min_amt;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAGrantRole
 */
struct UaGrantRole {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string bit;
    std::string account;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * `UAPqzTransfer` / `UAPqzTransferCompact`: the real `legs` and `decoys` legs of amount 0 the SDK draws from the registry
 * line's `0x0142` lists, every leg's position shuffled (CTR-UA-0029; their count one the set builds, 1, 2, 4 or 8),
 * `decoy_fee` the per-leg fee (decimal; at least the token's `minDecoyFee`, the contract's check).
 */
struct PqzTransferMulti {
    KeyRef signer;
    std::string chain;
    std::string token;
    std::string batch;
    uint64_t key_version;
    std::vector<PqzLeg> legs;
    uint32_t decoys;
    std::string decoy_fee;
    uint64_t valid_until_block;
    Envelope envelope;
    /**
     * the refused payment this one builds again, by its operation id: built on its nonce. Once that is spent: `PaymentLanded` where
     * one of its attempts landed, `PaymentNonceSpent` where another operation took it
     */
    std::optional<std::string> rebuilds = std::nullopt;
    /**
     * the holder's word on the exposure of its key of `token`, on a token of its own key without the opening alone: what it holds there
     * is decrypted under that key. Shown to the holder before; none: not given
     */
    std::optional<AcceptPqzTokenKeyExposure> accept_token_key_exposure = std::nullopt;
    /**
     * a second auditor for this payment, named by the payer alone ([`super::Confidential::pqz_transfer_second_auditor_review`] first):
     * 1, 2, 4 or 8 payees, the decoys among them; `decoy_fee` is 0 for one
     */
    std::optional<PqzSecondAuditor> second_auditor = std::nullopt;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UACancelNonceFor
 */
struct UaCancelNonceFor {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string lane;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * What [`pqz_anon_audit_scan`](crate::confidential::Confidential::pqz_anon_audit_scan) returns.
 */
struct PqzAnonAudit {
    /**
     * the final block the pages were read at
     */
    uint64_t block;
    std::vector<PqzAnonAuditDeposit> deposits;
    std::vector<PqzAnonAuditSpend> spends;
    /**
     * what the key this audit used is exposed to, where the caller had to accept it
     */
    std::optional<std::string> key_exposure;
};


/**
 * The cancel of one order (`CancelUAOrder` on its SCaaS sell token, `CancelDexOrder` on the DEX for an outside token's).
 */
struct CancelOrder {
    KeyRef signer;
    std::string chain;
    std::string sell_token;
    OrderTerms order;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAApproveTokenRelease
 */
struct UaApproveTokenRelease {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string kind;
    std::string version;
    std::string env_version;
    std::string initcode_hash;
    std::string impl_args_hash;
    std::string factory;
    std::string admin_generation;
    std::string until;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UARenounceRole
 */
struct UaRenounceRole {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string bit;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * `pqz_anon_post_asp_root`: the ASP's next root on this token's pool.
 */
struct PqzAnonPostAspRoot {
    /**
     * the pool's `aspUA`: a UA's key, or an `msig`
     */
    KeyRef key;
    std::string chain;
    std::string token;
    /**
     * `0x` + 128 hex
     */
    std::string root;
    std::optional<std::string> batch;
    uint64_t valid_until_block;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetTaxRate
 */
struct UaSetTaxRate {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string rate_ppm;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * `pqz_wrap_shield` (`WrapShield` on a PQZ token): wrap `amount_in` of `underlying` and shield it to `to_ua`.
 */
struct PqzWrapShield {
    KeyRef signer;
    std::string chain;
    std::string token;
    std::string batch;
    std::string underlying;
    std::string amount_in;
    std::string to_ua;
    /**
     * the client's record that the underlying charges the sender a fee on top of the amount (PWR-0015): set, the request is
     * refused `UnderlyingFeeOnTop` before anything is read, built or signed
     */
    bool underlying_fee_on_top;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UACancelRate
 */
struct UaCancelRate {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * `UAPqzTransferSingle` / `UAPqzTransferSingleCompact`: `amount` from the holder's account (the UA key `signer`, PQZ key
 * version `key_version`) to `to_ua`, a registered PQZ holder; the proof valid until block `valid_until_block`.
 */
struct PqzTransfer {
    KeyRef signer;
    std::string chain;
    std::string token;
    std::string batch;
    uint64_t key_version;
    std::string to_ua;
    std::string amount;
    uint64_t valid_until_block;
    Envelope envelope;
    /**
     * the refused payment this one builds again, by its operation id: built on its nonce. Once that is spent: `PaymentLanded` where
     * one of its attempts landed, `PaymentNonceSpent` where another operation took it
     */
    std::optional<std::string> rebuilds = std::nullopt;
    /**
     * the holder's word on the exposure of its key of `token`, on a token of its own key without the opening alone: what it holds there
     * is decrypted under that key. Shown to the holder before; none: not given
     */
    std::optional<AcceptPqzTokenKeyExposure> accept_token_key_exposure = std::nullopt;
};


/**
 * `UARollOverBatch`: roll each of `uas` over.
 */
struct ZetherRollOverBatch {
    KeyRef signer;
    std::string chain;
    std::string token;
    std::string batch;
    std::vector<std::string> uas;
    Envelope envelope;
};


/**
 * `UAPayUnderMandate`: the delegate's payment from the mandate wallet, its `entryRef` `metaPayId(meta)`.
 */
struct PayUnderMandate {
    KeyRef signer;
    std::string chain;
    std::string wallet;
    std::string token;
    std::string payee;
    std::string amount;
    std::string epoch;
    std::string batch;
    PayMeta meta;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAPqzSetVerifier
 */
struct UaPqzSetVerifier {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string next;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetMaxWrapSupply
 */
struct UaSetMaxWrapSupply {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string max_wrap_supply;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * `zether_anon_exclude`: a deposit's label taken out of the association set, for good.
 */
struct ZetherAnonExclude {
    /**
     * the holder of `FREEZE` on the token: a UA's key or an `msig` UA by its slots, through the router, or a native EVM key,
     * which sends the call itself. Who may be given the role is the token's level (CTR-GOV-0038: any holder, or an `msig` or a
     * contract, or a contract alone); the chain refuses a key that does not hold it
     */
    KeyRef key;
    std::string chain;
    std::string token;
    /**
     * `0x` + 64 hex
     */
    std::string label;
    /**
     * the issuer's own case reference, `0x` + 64 hex, not zero
     */
    std::string reference;
    /**
     * the router's lane, decimal; of no use to a native holder, as is `envelope`
     */
    std::string batch;
    /**
     * no fee: `fee` is 0
     */
    Envelope envelope;
};


/**
 * `UAExecute` on a mandate wallet: the owner's call, decoded only.
 */
struct Execute {
    KeyRef signer;
    std::string chain;
    std::string wallet;
    ExecuteCall call;
    std::string batch;
    Envelope envelope;
};


/**
 * `zether_anon_ragequit_sign`: the depositor's half.
 */
struct ZetherAnonRagequitSign {
    /**
     * the pool and the depositor's UA
     */
    ZetherAnonScanRequest scan;
    KeyRef key;
    ZetherAnonRagequitHandoff handoff;
    /**
     * the user's own native account sends it in place of a gateway, by its address (ZAP-0059 "The own account"): no gateway is
     * asked, and `submit` takes that account's path alone
     */
    std::optional<std::string> own_account;
    /**
     * the value the depositor confirmed
     */
    std::string value;
};


/**
 * `pqz_anon_deposit_hidden`: `amount` of the depositor's hidden balance into the pool.
 */
struct PqzAnonDepositHidden {
    /**
     * the open set whose pool keys the note is of
     */
    std::string seed;
    /**
     * the depositor's key: a UA's own, or an `msig` that may hold a PQZ key
     */
    KeyRef key;
    uint64_t key_version;
    std::string chain;
    std::string token;
    std::string amount;
    /**
     * none: a deposit for oneself
     */
    std::optional<AnonPayee> payee;
    /**
     * the payee's terms the person confirmed; with a payee alone
     */
    std::optional<AnonPayeeTerms> confirmed;
    /**
     * the nonce batch of the depositor's UA; none: 0
     */
    std::optional<std::string> batch;
    uint64_t valid_until_block;
    Envelope envelope;
    /**
     * the holder's word on the exposure of its key of `token`, on a token of its own key without the opening alone: step 1 decrypts
     * its balance under that key. Shown to the holder before; none: not given
     */
    std::optional<AcceptPqzTokenKeyExposure> accept_token_key_exposure;
    /**
     * the user's own native account, a path only of the steps `own_steps` names
     */
    std::optional<KeyRef> payer;
    /**
     * which of the deposit's two transactions the person chose `payer` to send, in place of a gateway (PQP-0093 "The own account"). Of
     * step 2 it counts as a path only where its quote passes both caps, and sends it on a new choice in
     * [`Confidential::pqz_anon_deposit_complete`]. None: `payer` is no path
     */
    std::optional<PqzAnonOwnSteps> own_steps;
    /**
     * the confirmation that names that account, beside `own_steps`
     */
    std::optional<ConfirmPayerLink> own_link;
    /**
     * the app hands step 2 to a job-API submitter
     */
    bool submitter;
    /**
     * of an `msig`: what its building member's wallet made ([`Confidential::pqz_anon_deposit_hidden_propose`])
     */
    std::optional<PqzAnonGroupDepositHidden> group;
    /**
     * of an `msig`: that member's attestation of this deposit ([`Confidential::pqz_anon_custody_attest`])
     */
    std::optional<PqzAnonCustodyAttestation> attestation;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAExecuteRate
 */
struct UaExecuteRate {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UARevokeApproval
 */
struct UaRevokeApproval {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string key;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetUaAuditorGroup
 */
struct UaSetUaAuditorGroup {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string ua;
    std::string group;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};

namespace uniffi {
struct FfiConverterSubmitPath;
} // namespace uniffi

/**
 * How an operation reaches the chain (spec §13.3).
 */
struct SubmitPath {
    friend uniffi::FfiConverterSubmitPath;
    /**
     * a gateway when the chain profile has one and the entry is one a gateway takes (door A), else a self-relay by `payer` when
     * given, else `SubmitPathNone`. A Zether pool entry never goes by `payer` here: its own account is only chosen, by `SelfRelay`
     * (ZAP-0059 "The own account")
     */
    struct kAuto {
        std::optional<KeyRef> payer;
    };
    /**
     * the chain profile's gateways, the same body to each
     */
    struct kGateway {
    };
    /**
     * an EIP-1559 transaction from the holder's own native EVM key, which pays the gas
     */
    struct kSelfRelay {
        KeyRef payer;
    };
    SubmitPath(kAuto variant): variant(variant) {}
    SubmitPath(kGateway variant): variant(variant) {}
    SubmitPath(kSelfRelay variant): variant(variant) {}

    SubmitPath(const SubmitPath &other): variant(other.variant) {}
    SubmitPath(SubmitPath &&other): variant(std::move(other.variant)) {}

    SubmitPath &operator=(const SubmitPath &other) {
        variant = other.variant;
        return *this;
    }

    SubmitPath &operator=(SubmitPath &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kAuto, kGateway, kSelfRelay> &get_variant() const {
        return variant;
    }

private:
    std::variant<kAuto, kGateway, kSelfRelay> variant;

    SubmitPath();
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetConfFeeFloors
 */
struct UaSetConfFeeFloors {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string fee_rate_ppm;
    std::string fee_floor;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UADisableAuditor
 */
struct UaDisableAuditor {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string auditor_ua;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A chain as the app's release pins it (spec §4).
 */
struct ChainProfile {
    /**
     * `scaas-testnet`, `<chain>-mainnet`, `<chain>-testnet`
     */
    std::string key;
    Family family;
    /**
     * EVM and Hedera
     */
    std::optional<uint64_t> chain_id;
    /**
     * `0x` + 64 hex (NET-ALL-0024): every SCaaS EIP-712 domain's salt, pinned on every connection; NET-ALL-0022's word, derived
     * from the chain's identity: EVM and Hedera from block 0's hash and `chain_id` (the pool checks it); every other family from
     * the identity `family_params` names, checked at `Sdk::open`
     */
    std::string chain_uid;
    std::vector<EndpointConfig> rpc;
    Policy rpc_policy;
    /**
     * scaas-node gateways; empty: no gateway path on this chain
     */
    std::vector<EndpointConfig> gateways;
    std::optional<std::string> registry;
    std::optional<std::string> factory;
    std::optional<std::string> router;
    Finality finality;
    /**
     * the chain's per-transaction cap of the **regular** gas (EIP-7825 on a chain applying EIP-8037) when it has one, from
     * the release data: a quote's regular bound is held to it, its gas limit (regular + state) to the block gas limit. A
     * chain capping the whole gas limit (EIP-7825 without EIP-8037) is not supported (merged-tree review M19, 2026-11-20)
     */
    std::optional<uint64_t> tx_gas_cap;
    /**
     * the reviewed token list (spec §8.2): a token not on it is `unlisted` wherever it is shown
     */
    std::vector<ListedToken> tokens;
    /**
     * gas figures measured on this chain, shipped with its release data (owner 2026-11-19, gas-table rulings; spec §13.3);
     * first in every lookup, base and verify each on its own
     */
    GasRows gas;
    /**
     * the further gas tables this chain uses, by name, only because it names them here (explicit opt-in): module tables of
     * [`SdkConfig::gas_tables`] in this order, and `"reference"` for the SDK's forge-generated reference table, read after
     * every module table; a name the SDK does not hold is `Argument` at `Sdk::open`
     */
    std::vector<std::string> gas_opt_in;
    /**
     * the longest an operation's `validUntil` may lie ahead of the SDK's clock on this chain, in seconds; `None`:
     * `Limits::max_valid_secs` (default 86 400, one day) (owner 2026-11-19, T13b ruling 1)
     */
    std::optional<uint64_t> max_valid_secs;
    /**
     * the PQZ verifiers a verifier-mode token's verdict is asked of (spec §9.3): a list of endpoints with its own policy,
     * `failover` (the default) or `strict_majority` (ARCH-POS-0015; owner 2026-11-19, T16-a), each with its own credential;
     * empty: no verdict on this chain (`VerdictRefused`)
     */
    std::vector<EndpointConfig> verifiers;
    Policy verifier_policy;
    /**
     * the SCaaS DEXes of the chain (NET-ALL-0024): an order or a cancel naming a DEX not here is refused before anything is
     * signed (CLI-SGN-0035, `DexNotListed`)
     */
    std::vector<ListedDex> dexes;
    /**
     * the reviewed wrapped tokens a `UAWrapOrder` may mint (`Expect::WrapOrder`'s list; `DexNotListed` for another)
     */
    std::vector<std::string> wrappers;
    /**
     * the family data a non-EVM read needs beyond the fields above (spec §8.7 rule 2), release data as the rest, with the
     * chain's identity (NET-ALL-0022); `None` on an EVM chain profile only. Params of another family than `family`, a field out of
     * its form, or none on a non-EVM chain profile are `Argument` at `Sdk::open`
     */
    std::optional<FamilyParams> family_params;
    /**
     * the chain's L1 data fee model of a self-relay quote (plan T38, spec §27.3; T26 B2-1): `OpStack` on Base, Celo and OP
     * (the node's `params.l1_fee = "op-stack"`), added to `max_cost`; `InEstimate` on Arbitrum, in the gas limit; `Linea` on
     * Linea, in the fees; `None`: no L1 fee and no L1 read. EVM chain profiles only (`Argument` at
     * `Sdk::open` on another family)
     */
    std::optional<L1Fee> l1_fee;
    /**
     * the kinds this chain cannot carry, disabled by the owner (2026-11-22, ARCH-POS-0018 confirmed: OP, Arbitrum, Base mainnet
     * and Celo, the kinds whose largest transaction is above the chain's limit): a UA kind by its name (`mldsa65`), the PQZ token and key
     * attachment as `pqz`; an operation signed by such a kind, a registration of it, a PQZ operation or attachment is
     * `KindDisabled` before anything is signed. A name the SDK does not know is `Argument` at `Sdk::open`
     */
    std::vector<std::string> disabled_kinds;
    /**
     * Whether the chain's RPC is trusted on a read pinned by block hash (owner 2026-11-22, decisions ARCH-POS-0020 (2); the
     * chain profile's `pinnedReads`, default true): false on Moonbeam and Moonbase, whose RPC answers a read pinned by a made-up
     * hash. With false, every pinned read (CLI-RPC-0005: a decisive read, a read feeding a decryption) is refused by name,
     * `PinnedReadsUntrusted`; plain reads work. EVM chain profiles only (`Argument` at `Sdk::open` on another family)
     */
    bool pinned_reads = true;
    /**
     * the Zether pool's release row; `None`: no pool proof is made on this chain (feature `zether-anon`)
     */
    std::optional<ZetherPoolRelease> zether_pool = std::nullopt;
    /**
     * where the signers of the chain's PQZ verifiers take authenticated requests (PQP-0097; feature `pqz`), release data as
     * `verifiers`, which stays the list asked without one. One entry a signer; a signer not here has no path and is not asked.
     * `Argument` at `Sdk::open`: a UA out of its form or named twice; `EndpointScheme`: an endpoint not HTTPS, loopback excepted
     */
    std::vector<PqzSignerConfig> pqz_signers = {};
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UARetireConfTaxClass
 */
struct UaRetireConfTaxClass {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string tax_class;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetAuditorUA
 */
struct UaSetAuditorUa {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string new_auditor;
    std::string epoch;
    std::string consent;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetTokenKindEnabled
 */
struct UaSetTokenKindEnabled {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string kind;
    bool on;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAPublishDexEnv
 */
struct UaPublishDexEnv {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string env_version;
    std::string env;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * `pqz_anon_exclude`: a deposit taken out of the association set, for good.
 */
struct PqzAnonExclude {
    /**
     * the holder of `FREEZE` on the token: an `msig` UA by its slots or another UA's key, by the router; a native EVM key,
     * which sends the call itself
     */
    KeyRef key;
    std::string chain;
    std::string token;
    uint64_t deposit_no;
    /**
     * the issuer's own case reference, `0x` + 64 hex, not zero
     */
    std::string reference;
    /**
     * the router's lane, decimal; of no use to a native holder, as is `envelope`
     */
    std::string batch;
    /**
     * no fee: `fee` is 0
     */
    Envelope envelope;
};


/**
 * The cancel of every order of one lane below `min_nonce` (`POST /v1/dex/cancel-all`).
 */
struct CancelAll {
    KeyRef signer;
    std::string chain;
    std::string sell_token;
    /**
     * the DEX whose factory names the sell token's form; on the chain profile's list
     */
    std::string dex;
    std::string batch;
    /**
     * `None`: the lane's floor read now plus one (every order signed at the floor)
     */
    std::optional<std::string> min_nonce;
};


/**
 * `zether_anon_custody_check`.
 */
struct ZetherAnonCustodyCheck {
    std::string seed;
    std::string chain;
    std::string token;
    std::string msig;
    /**
     * the record this device is asked to approve
     */
    ZetherAnonCustodyRecord record;
    ZetherAnonCustodyAttestation attestation;
    /**
     * of a payment KEM version alone: this cosigner approves it, so the attestation is kept, sealed: what a later published
     * request of the version is held to
     */
    bool approve;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAPqzCancelVerifier
 */
struct UaPqzCancelVerifier {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * The auditor's read of one pool.
 */
struct PqzAnonAuditRequest {
    /**
     * the auditor's UA key (`KeyRef::Ua`): its PQZ keys at every version, never a pool handle. An `msig` auditor's is
     * `KeyRef::Msig` with one `Member` slot, whose seed is the wallet that holds the group's PQZ keys; nothing is signed
     */
    KeyRef signer;
    std::string chain;
    /**
     * `0x` + 40 hex
     */
    std::string token;
    /**
     * on an `OFFCHAIN` token: the block its link transactions are looked for from, the token's first one, or a later one where
     * the evidence of every link before it is kept
     */
    uint64_t from_block;
    /**
     * the caller's word that the auditor accepts the exposure of its key of `token`, a token with its own key and no opening: the
     * token's verifier can recover that key, and whoever holds it reads every amount the auditor reads in that token. It accepts
     * nothing on another token
     */
    bool accept_token_key_exposure;
};


/**
 * `review_register`: the UA key `key` (a seed's `KeyRef::Ua`, or a stored key row) registered on `chain`, its writes self-relayed by `payer` (a
 * native `evm` key).
 */
struct Register {
    KeyRef key;
    std::string chain;
    RegisterAttrs attrs;
    KeyRef payer;
};


struct RevokeMandate {
    KeyRef signer;
    std::string chain;
    /**
     * the contract (`0x` + 40 hex): a token, or a mandate wallet
     */
    std::string contract;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string token;
    Envelope envelope;
};


/**
 * What the payee expects of an imported operation: its chain, its own ids (`0x` + 64 hex: a pay or transfer must name one as
 * `to`), and the native key that will submit it (`SubmitPath::SelfRelay`).
 */
struct ImportExpect {
    std::string chain;
    std::vector<std::string> payee;
    KeyRef payer;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UADeprecateToken
 */
struct UaDeprecateToken {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string kind;
    std::string version;
    std::string reason;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * `UAPqzUnshieldUnwrap` (`WRAPPED_PQZ`): `amount` out, unwrapped by leg `underlying` to `recipient`, at least `min_out`.
 */
struct PqzUnshieldUnwrap {
    KeyRef signer;
    std::string chain;
    std::string token;
    std::string batch;
    uint64_t key_version;
    std::string underlying;
    std::string recipient;
    std::string amount;
    std::string min_out;
    uint64_t valid_until_block;
    Envelope envelope;
    /**
     * the holder's word on the exposure of its key of `token`, on a token of its own key without the opening alone: what it holds there
     * is decrypted under that key. Shown to the holder before; none: not given
     */
    std::optional<AcceptPqzTokenKeyExposure> accept_token_key_exposure = std::nullopt;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetMaxSupply
 */
struct UaSetMaxSupply {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string max_supply;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * `mtxPay`: a `UAMetaTransfer` whose `entryRef` is `metaPayId(meta)`, on its pay lane, signed under `Expect::PayMeta`.
 */
struct Pay {
    KeyRef signer;
    std::string chain;
    std::string token;
    std::string to;
    std::string value;
    PayMeta meta;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAMint
 */
struct UaMint {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string to;
    std::string amount;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetVerifierFee
 */
struct UaSetVerifierFee {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string next;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * `zether_anon_set_asp_root`: the ASP's `seq`-th root.
 */
struct ZetherAnonSetAspRoot {
    /**
     * the pool's `aspUA`: a UA's key
     */
    KeyRef key;
    std::string chain;
    std::string token;
    /**
     * `0x` + 64 hex
     */
    std::string root;
    uint64_t seq;
    /**
     * the user's own native account sends it in place of a gateway, by its address (ZAP-0059 "The own account"): no gateway is
     * asked, and `submit` takes that account's path alone
     */
    std::optional<std::string> own_account;
    uint64_t valid_until_block;
};


/**
 * A taxed payment from a note of the wallet's: `zether_anon_tax_review`, then `zether_anon_tax_pay`.
 */
struct ZetherAnonTaxPay {
    /**
     * the pool, the UA whose note it is and how it is scanned
     */
    ZetherAnonScanRequest scan;
    ZetherAnonNoteRef note;
    /**
     * the caller's id of this payment, one for every try of it: the seller's side is read once under it
     */
    std::string payment;
    ZetherTaxPay pay;
    /**
     * a fee paid to the gateway inside the payment, its amount hidden: decimal shielded units. What the token's floor makes
     * certain of it lowers the public fee; its payee is the account the gateway names. `None`, 0: no such fee
     */
    std::optional<std::string> hidden_fee;
    /**
     * the gateway to go through, by its index in the chain's list (`None`: the first that takes it)
     */
    std::optional<uint32_t> gateway;
    /**
     * the user's own native account sends it in place of a gateway, by its address (ZAP-0059 "The own account"): with no relayer
     * and no fee, no gateway asked. Never a default; `Argument` beside a relayer
     */
    std::optional<std::string> own_account;
    /**
     * that account as the person was shown it beside what the chain ties to it, asked before anything is opened or proved
     */
    std::optional<ConfirmPayerLink> own_link;
    /**
     * give the auditor its copies where the token leaves it to the payer (`None`: the token's default)
     */
    std::optional<ZetherAuditorChoice> auditor;
    ZetherTaxReference reference;
    /**
     * under `CREATOR`: whom the change pays; none: the wallet itself
     */
    std::optional<AnonPayee> payee;
    std::optional<AnonPayeeTerms> confirmed;
    /**
     * one of the chain's offsets of `validUntilBlock` from the head's block (ZAP-0052)
     */
    uint64_t valid_blocks;
    /**
     * other accounts to ask about in the seller's read, each what the seller is asked, in one order: that read does not show which
     * of them is paid
     */
    std::vector<std::string> read_with;
    /**
     * the review says to wait where fewer deposits than this are certain to be able to have funded the payment
     */
    std::optional<uint64_t> least_deposits;
    /**
     * the UA of a second auditor for this payment alone, which reads the payee's leg (SAU-0070; `None`: none, and the SDK never proposes
     * one). The review says who it is, what it learns and what naming it costs a payer from a note
     */
    std::optional<std::string> second_auditor = std::nullopt;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAUnfreeze
 */
struct UaUnfreeze {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string account;
    std::string ref_id;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAUnpause
 */
struct UaUnpause {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string ref_id;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


struct AddReserve {
    KeyRef signer;
    std::string chain;
    /**
     * the contract (`0x` + 40 hex): a token, or a mandate wallet
     */
    std::string contract;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string underlying;
    std::string amount;
    /**
     * the client's record that the underlying charges the sender a fee on top of the amount (PWR-0015):
     * set, the request is refused `UnderlyingFeeOnTop` before anything is read, built or signed
     */
    bool underlying_fee_on_top;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UADeprecateDex
 */
struct UaDeprecateDex {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string version;
    std::string reason;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


struct DelegateRevoke {
    KeyRef signer;
    std::string chain;
    /**
     * the contract (`0x` + 40 hex): a token, or a mandate wallet
     */
    std::string contract;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string token;
    std::string epoch;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetTaxRecipient
 */
struct UaSetTaxRecipient {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string tax_recipient;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * `UAPrepareAcc` (`half` 0 or 1 of the materialisation) and `UAPqzRollOver` (`n` pending entries) of `ua`'s account at key
 * version `key_version`.
 */
struct PqzAccountOp {
    KeyRef signer;
    std::string chain;
    std::string token;
    std::string batch;
    std::string ua;
    uint64_t key_version;
    /**
     * `half` for `UAPrepareAcc`, `n` for `UAPqzRollOver`
     */
    std::string value;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetProofStore
 */
struct UaSetProofStore {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string next;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UACreateToken
 */
struct UaCreateToken {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string kind;
    std::string version;
    std::string salt;
    std::string config;
    std::optional<std::string> pool;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetMarket
 */
struct UaSetMarket {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string base;
    std::string quote;
    bool listed;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * The transfer on ids (`UAMetaTransfer`, entry `mtxExecuteTransfer`, `POST /v1/ua-metatx`; owner 2026-11-18, ruling 6): a plain
 * transfer, `entryRef = 0` on the lane `batch` the caller names, its nonce read, signed under `Expect::Transfer` (owner
 * 2026-11-19, ruling D): not recorded on chain as a payment, and a retry of the same request reads the same lane nonce.
 */
struct Transfer {
    KeyRef signer;
    std::string chain;
    std::string token;
    /**
     * the receiver's 32-byte id (a native address zero-padded, or a UA)
     */
    std::string to;
    std::string value;
    /**
     * the lane, decimal
     */
    std::string batch;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetGroupAuditor
 */
struct UaSetGroupAuditor {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string group;
    std::string auditor_ua;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAApproveRelease
 */
struct UaApproveRelease {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string contract_class;
    std::string kind;
    std::string version;
    std::string env_version;
    std::string init_selector;
    std::string interface_id;
    std::string initcode_hash;
    std::string impl_args_hash;
    std::string factory;
    std::string admin_generation;
    std::string until;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * `zether_anon_deposit_public`: a public denomination of the depositor's own balance into the pool.
 */
struct ZetherAnonDepositPublic {
    /**
     * the open set whose pool keys the note is of
     */
    std::string seed;
    /**
     * the depositor's key: a UA's or a native EVM one, or a group's (`KeyRef::Msig`, `KeyRef::BlsMulti`)
     */
    KeyRef key;
    std::string chain;
    std::string token;
    std::string denomination;
    /**
     * none: a deposit for oneself
     */
    std::optional<AnonPayee> payee;
    /**
     * the payee's terms the person confirmed; with a payee alone
     */
    std::optional<AnonPayeeTerms> confirmed;
    uint64_t valid_until_block;
    /**
     * writes a dummy delivery record, so a deposit for oneself looks like a payment
     */
    bool dummy;
    /**
     * of a group's deposit: what its builder's wallet made of these same fields
     */
    std::optional<ZetherAnonGroupDeposit> group;
    /**
     * of an `msig`'s deposit: the building member's attestation of it (role 1)
     */
    std::optional<ZetherAnonCustodyAttestation> attestation;
    /**
     * always absent: no form of this call has a second auditor, and one that is asked for is `SecondAuditorFormUnsupported`, before
     * anything is read (SAU-0070)
     */
    std::optional<std::string> second_auditor = std::nullopt;
};


/**
 * `UARollOver`: roll `ua`'s pending balance over (`n`: the entries to take).
 */
struct ZetherRollOver {
    KeyRef signer;
    std::string chain;
    std::string token;
    std::string batch;
    std::string ua;
    std::string n;
    Envelope envelope;
};


/**
 * [`Wallet::create_public_wraps`]'s request.
 */
struct CreatePublicWraps {
    std::string chain;
    /**
     * `0x` + 40 hex
     */
    std::string underlying;
    WrapKind wrap_kind;
    /**
     * the native `evm` key that sends the transactions itself, the caller's word (PWR-0013 rule 1)
     */
    KeyRef payer;
    /**
     * the client's own record that the underlying charges the sender a fee on top of the amount (CTR-TOK-0011): refused
     * `UnderlyingFeeOnTop`, nothing built
     */
    bool underlying_fee_on_top;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAAcceptAdmin
 */
struct UaAcceptAdmin {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAProposeRate
 */
struct UaProposeRate {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string leg;
    std::string num;
    std::string den;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A taxed confidential payment from the holder's Zether account (`seed`, `account`).
 */
struct ZetherTaxPayment {
    std::string seed;
    uint32_t account;
    std::string chain;
    std::string token;
    std::string batch;
    /**
     * the caller's id of this payment, one for every try of it: what the payment is encrypted to is read once under it
     */
    std::string payment;
    ZetherTaxPay pay;
    std::optional<ZetherHiddenFee> hidden_fee;
    /**
     * the hidden-fee accounts of other relayers a retry may turn to: read and kept with the payment's own
     */
    std::vector<std::string> relayers;
    /**
     * give the auditor its copy where the token leaves it to the payer (`None`: the token's default)
     */
    std::optional<ZetherAuditorChoice> auditor;
    /**
     * whose auditor the payment names (`None`: the sender's); the recipient's side is the payee's alone
     */
    std::optional<ZetherAuditorOf> auditor_of;
    /**
     * 0 none, 1 the auditor is the sender's, 2 the payee's
     */
    uint8_t auditor_check;
    ZetherTaxReference reference;
    uint64_t valid_until_block;
    Envelope envelope;
    /**
     * other accounts to ask about in the same read, each what the payee is asked, in one order: that read does not show which of
     * them is paid; nothing of them is kept
     */
    std::vector<std::string> read_with;
    /**
     * the BSGS table and bound bits (`None`: the facade's defaults for this target)
     */
    std::optional<uint32_t> table_bits;
    std::optional<uint32_t> bound_bits;
    /**
     * the UA of a second auditor for this payment alone, which reads the payee's leg (SAU-0070; `None`: none, and the SDK never
     * proposes one). The review says who it is and what it learns, and its word covers that
     */
    std::optional<std::string> second_auditor = std::nullopt;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UADisableWrap
 */
struct UaDisableWrap {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string leg;
    std::string reason;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UACreateDex
 */
struct UaCreateDex {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string version;
    std::string salt;
    std::string config;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAOperatorTransfer
 */
struct UaOperatorTransfer {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string account;
    std::string to;
    std::string amount;
    std::string ref_id;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAMintToUA
 */
struct UaMintToUa {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string to;
    std::string amount;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetUaAuditor
 */
struct UaSetUaAuditor {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string ua;
    std::string auditor_ua;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * What [`Confidential::zether_anon_audit_scan`] returns, in the pool's order.
 */
struct ZetherAnonAudit {
    /**
     * the final block the scan's last pages were read at
     */
    uint64_t block;
    std::vector<ZetherAnonAuditDeposit> deposits;
    std::vector<ZetherAnonAuditSpend> spends;
};


struct WrapLeg {
    KeyRef signer;
    std::string chain;
    /**
     * the contract (`0x` + 40 hex): a token, or a mandate wallet
     */
    std::string contract;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string underlying;
    std::string amount;
    /**
     * the client's record that the underlying charges the sender a fee on top of the amount (PWR-0015):
     * set, the request is refused `UnderlyingFeeOnTop` before anything is read, built or signed
     */
    bool underlying_fee_on_top;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAApproveDexRelease
 */
struct UaApproveDexRelease {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string version;
    std::string env_version;
    std::string initcode_hash;
    std::string impl_args_hash;
    std::string factory;
    std::string admin_generation;
    std::string until;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAPublishClassEnv
 */
struct UaPublishClassEnv {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string contract_class;
    std::string kind;
    std::string env_version;
    std::string env;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAForceTransfer
 */
struct UaForceTransfer {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string record_id;
    std::string amount;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


struct UnwrapToUa {
    KeyRef signer;
    std::string chain;
    /**
     * the contract (`0x` + 40 hex): a token, or a mandate wallet
     */
    std::string contract;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string underlying;
    std::string wrapped;
    std::string to;
    std::string min_out;
    Envelope envelope;
};


/**
 * The credits after the request's place, oldest first within each key version.
 */
struct PqzReceivedPage {
    std::vector<PqzReceived> credits;
    /**
     * the place the next call goes on from
     */
    uint64_t key_version;
    uint64_t handled;
    /**
     * the last credit of the last key version is among them
     */
    bool complete;
    /**
     * the final block they were read at
     */
    uint64_t block;
    /**
     * the nodes that served the read, each by its digest
     */
    std::vector<std::string> sources;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAPqzRevokeVerifier
 */
struct UaPqzRevokeVerifier {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAEnableFeature
 */
struct UaEnableFeature {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string bit;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetWrapLimits
 */
struct UaSetWrapLimits {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string legs;
    bool net_unwrap;
    bool wrap_list;
    bool unwrap_list;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


struct WrapToUa {
    KeyRef signer;
    std::string chain;
    /**
     * the contract (`0x` + 40 hex): a token, or a mandate wallet
     */
    std::string contract;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string underlying;
    std::string amount;
    std::string to;
    /**
     * the client's record that the underlying charges the sender a fee on top of the amount (PWR-0015):
     * set, the request is refused `UnderlyingFeeOnTop` before anything is read, built or signed
     */
    bool underlying_fee_on_top;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAPause
 */
struct UaPause {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string ref_id;
    std::string until;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetExchangeTarget
 */
struct UaSetExchangeTarget {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string exchange_target;
    bool listed;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * `UARelayFee` (CTR-MTX-0027): a fee to `payee` for relaying the operation `call`, bound by the hash of its signed calldata; the
 * gateway job carries that operation as its `call` (`scaas-ua` `relay_fee_op`; owner 2026-11-19, ruling F).
 */
struct RelayFee {
    KeyRef signer;
    std::string chain;
    std::string token;
    /**
     * the operation paid for: an operation id of this SDK (`Op::submit`'s), signed, on this chain, with a gateway job form;
     * its contract is the signed `target`
     */
    std::string call;
    std::string payee;
    std::string value;
    std::string batch;
    uint64_t valid_until;
    std::string relayer;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAEnrolAuditorKey
 */
struct UaEnrolAuditorKey {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string key;
    std::string pop;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * One entry for its second auditor to read.
 */
struct PqzSecondAuditorReadRequest {
    /**
     * the second auditor's UA key (`KeyRef::Ua`)
     */
    KeyRef second_auditor;
    std::string chain;
    std::string token;
    /**
     * the payment's reference, as the list gives it
     */
    std::string entry_ref;
};


/**
 * What a scan reads: the pool `token` of `chain`, for `ua` on the open seed `seed`.
 */
struct PqzAnonScanRequest {
    std::string seed;
    /**
     * `0x` + 64 hex
     */
    std::string ua;
    std::string chain;
    /**
     * `0x` + 40 hex
     */
    std::string token;
    /**
     * the UA's key, whose PQZ keys read the amount of an own hidden deposit; none: that amount and what depends on it is
     * `unknown`
     */
    std::optional<KeyRef> signer;
    /**
     * under `NAMED_ASP`: the posted roots' leaf lists this call hands
     */
    std::optional<PqzAnonAspLists> asp;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetConfTaxClass
 */
struct UaSetConfTaxClass {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string tax_class;
    std::string tax_mode;
    std::string rate_min_ppm;
    std::string rate_max_ppm;
    bool capped;
    std::string floor;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAEnableAuditor
 */
struct UaEnableAuditor {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string auditor_ua;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetWrapMember
 */
struct UaSetWrapMember {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string account;
    bool can_wrap;
    bool can_unwrap;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetAuditorKey
 */
struct UaSetAuditorKey {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string new_key;
    std::string epoch;
    std::string pop;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * An auditor's consent to enter a Zether token's auditor list (ABS-0006): `AuditorListConsent(token, auditor,
 * keyVersion, chainUid)` in the token's domain, no epoch; `keyVersion` is 0, since on Zether the auditor's UA is its key.
 */
struct AuditorListConsent {
    /**
     * the auditor's Zether UA (`kind` 0x0141)
     */
    KeyRef signer;
    std::string chain;
    std::string token;
};


/**
 * `pqz_anon_deposit_public`: a public denomination of the depositor's own balance into the pool.
 */
struct PqzAnonDepositPublic {
    /**
     * the open set whose pool keys the note is of
     */
    std::string seed;
    /**
     * the depositor's key: a UA's own, or an `msig` that may hold a PQZ key
     */
    KeyRef key;
    std::string chain;
    std::string token;
    std::string denomination;
    /**
     * none: a deposit for oneself
     */
    std::optional<AnonPayee> payee;
    /**
     * the payee's terms the person confirmed; with a payee alone
     */
    std::optional<AnonPayeeTerms> confirmed;
    /**
     * the nonce batch of the depositor's UA; none: 0
     */
    std::optional<std::string> batch;
    uint64_t valid_until_block;
    /**
     * of an `msig`: what its building member's wallet made ([`Confidential::pqz_anon_deposit_public_propose`])
     */
    std::optional<PqzAnonGroupDepositPublic> group;
    /**
     * of an `msig`: that member's attestation of this deposit ([`Confidential::pqz_anon_custody_attest`])
     */
    std::optional<PqzAnonCustodyAttestation> attestation;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UADeprecateRelease
 */
struct UaDeprecateRelease {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string contract_class;
    std::string kind;
    std::string version;
    std::string reason;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A taxed confidential payment from the holder's account (the UA key `signer`, PQZ key version `key_version`).
 */
struct PqzTaxPayment {
    KeyRef signer;
    std::string chain;
    std::string token;
    std::string batch;
    uint64_t key_version;
    /**
     * the caller's id of this payment, one for every try of it: what the payment is encrypted to is read once under it
     */
    std::string payment;
    PqzTaxPay pay;
    std::optional<PqzHiddenFee> hidden_fee;
    /**
     * give the auditor its copy where the token leaves it to the payer
     */
    bool audited;
    PqzTaxReference reference;
    uint64_t valid_until_block;
    Envelope envelope;
    /**
     * other sellers to ask about in the same read: it may reduce what the node learns and guarantees nothing (an envelope's own
     * read names its reader); no answer about them is kept
     */
    std::vector<std::string> read_with;
    /**
     * read by the agreement of three nodes or more even with a node of the user's own: what an envelope to an `msig` needs.
     * `TAX_READ_UNVERIFIED` where the chain profile lists fewer than three
     */
    bool read_agreed;
    /**
     * the operations [`PqzTaxReview::paid`] named, once the person saw that this reference, or this payment, is already paid and
     * goes on
     */
    std::vector<std::string> paid_confirmed;
    /**
     * the holder's word on the exposure of its key of `token`, on a token of its own key without the opening alone: what it holds there
     * is decrypted under that key. Shown to the holder before; none: not given
     */
    std::optional<AcceptPqzTokenKeyExposure> accept_token_key_exposure = std::nullopt;
    /**
     * a second auditor for this payment, named by the payer alone (SAU-0070): [`PqzTaxReview::second`] is what it will do, and the
     * payment takes its word. It names no reference of its own: the payment's is the one
     */
    std::optional<PqzSecondAuditor> second_auditor = std::nullopt;
};


/**
 * One line of the pool: its root, its live note (if any) and its state.
 */
struct PqzAnonNote {
    PqzAnonNoteId id;
    /**
     * the label's deposit and its depositor, `0x` + 64 hex: who can revoke a received `CREATOR` note until it has left the pool
     */
    uint64_t deposit_no;
    std::string depositor;
    /**
     * the live note's leaf index
     */
    std::optional<uint32_t> position;
    /**
     * the root's value and the live note's
     */
    PqzAnonAmount value;
    PqzAnonAmount live_value;
    PqzAnonNoteState state;
    std::optional<PqzAnonApart> apart;
    std::optional<PqzAnonExit> exit;
    /**
     * the payment KEM version and the address number a received note was paid to
     */
    std::optional<uint64_t> kem_version;
    std::optional<uint32_t> k;
    std::vector<PqzAnonSpend> spends;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UARevokeRole
 */
struct UaRevokeRole {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string bit;
    std::string account;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * `update_msig` (CTR-UA-0044): the `msig` `ua` on `chain`'s registry becomes `structure` (every slot, the stored ones unchanged,
 * new members appended), `enabled` the slots that count, valid to block `valid_until_block`; signed by `slots` of the
 * **stored** structure, sent by `payer`.
 */
struct UpdateMsig {
    std::string chain;
    std::string ua;
    MsigStructureArgs structure;
    std::vector<uint16_t> enabled;
    uint64_t valid_until_block;
    std::vector<MsigSlot> slots;
    KeyRef payer;
    /**
     * the caller's facts for `plan_msig_update` (M4, owner 2026-11-19): a token names this `msig` as its PQZ verifier; the UA is
     * in use on a family with no `msig` update yet. Whether it holds a PQZ key is read (`pqzKeyAt(ua, 0)`).
     */
    bool verifier;
    bool family_without_update;
};


/**
 * What a taxed payment pays and says.
 */
struct PqzAnonTaxTerms {
    PqzTaxPay pay;
    /**
     * a relayer's fee paid inside the payment, its amount hidden, beside a public `fee_b` of 0; its payee is the account the relayer
     * named to the person
     */
    std::optional<PqzHiddenFee> hidden_fee;
    /**
     * what that relayer asked, in shielded units: a hidden fee above it is warned of
     */
    std::optional<std::string> quote;
    PqzTaxReference reference;
};


struct Unwrap {
    KeyRef signer;
    std::string chain;
    /**
     * the contract (`0x` + 40 hex): a token, or a mandate wallet
     */
    std::string contract;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string wrapped;
    std::string recipient;
    std::string min_out;
    Envelope envelope;
};


/**
 * `prepare_native_send`'s request.
 */
struct NativeSend {
    /**
     * a native `evm` key
     */
    KeyRef key;
    std::string chain;
    /**
     * `0x` + 40 hex
     */
    std::string to;
    /**
     * wei, decimal
     */
    std::string value;
    /**
     * `0x` hex calldata, or none
     */
    std::optional<std::string> data;
    /**
     * the EIP-2718 type asked: 0, 1 or 2 (2 only where the chain has a base fee); `None`: 2 where it has one, else 0.
     * `TxTypeRefused` otherwise (3 and 4 never)
     */
    std::optional<uint8_t> tx_type;
};


/**
 * The cancel of one wrap order (`CancelUAWrapOrder` on the underlying `token`).
 */
struct CancelWrapOrder {
    KeyRef signer;
    std::string chain;
    std::string token;
    WrapOrderTerms order;
};


struct Burn {
    KeyRef signer;
    std::string chain;
    /**
     * the contract (`0x` + 40 hex): a token, or a mandate wallet
     */
    std::string contract;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string amount;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetKycProvider
 */
struct UaSetKycProvider {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string provider;
    bool enabled;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetTaxAccountOf
 */
struct UaSetTaxAccountOf {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string seller;
    std::string account;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetConfTaxAccount
 */
struct UaSetConfTaxAccount {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string account;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * The new auditor's consent to a set-auditor (spec 2026-11-18 set-auditor §5.2): `AuditorConsent(token, auditor, epoch,
 * chainUid)` in the confidential token's domain.
 */
struct AuditorConsent {
    /**
     * PQZ: the auditor's UA key; Zether: the auditor's Zether UA (`kind` 0x0141)
     */
    KeyRef signer;
    std::string chain;
    std::string token;
    uint32_t epoch;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UARecordOrder
 */
struct UaRecordOrder {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string order_id;
    std::optional<std::string> document_hash;
    std::string subject;
    std::string beneficiary;
    std::string max_amount;
    std::string freeze_until;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetChainEntries
 */
struct UaSetChainEntries {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string entries;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * One balance entry for its auditor to read, by its place alone.
 */
struct PqzAuditReadRequest {
    /**
     * the auditor's UA key (`KeyRef::Ua`)
     */
    KeyRef auditor;
    std::string chain;
    std::string token;
    /**
     * the account that made the entry, and its send counter then
     */
    std::string from_ua;
    uint64_t send_counter;
    /**
     * the caller's word that the auditor accepts the exposure of its key of `token`, a token with its own key and no opening: the
     * token's verifier can recover that key, and whoever holds it reads every amount the auditor reads in that token. It accepts
     * nothing on another token
     */
    bool accept_token_key_exposure;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetGrant
 */
struct UaSetGrant {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string bit;
    std::string holder;
    std::string terms;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UATransferAdmin
 */
struct UaTransferAdmin {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string new_admin;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A trade order (`TradeOrder`'s named fields, CTR-DEX-0015): sold `amount` of `sell_token` for at least `receive_amount` of
 * `receive_token`, each settlement at least `min_fill` unless it closes the order.
 */
struct TradeOrder {
    KeyRef signer;
    std::string chain;
    std::string sell_token;
    /**
     * a DEX of the chain profile's list (CLI-SGN-0035)
     */
    std::string dex;
    std::string receive_token;
    std::string amount;
    std::string receive_amount;
    std::string min_fill;
    /**
     * the DEX fee rate the order accepts on what it receives, in millionths (at most 10,000)
     */
    std::string fee;
    std::string relayer;
    /**
     * `None`: 0 (the signer receives)
     */
    std::optional<std::string> destination;
    /**
     * 1 IOC, 2 ESCROW (with IOC, SCaaS sell tokens only), 4 reserved by the venue
     */
    uint8_t flags;
    /**
     * the order lane, decimal (not an envelope's lane)
     */
    std::string batch;
    /**
     * `None`: the lane's floor (`minNonce(from, batch)` on the sell token, or on the DEX for an outside token) read now
     */
    std::optional<std::string> nonce;
    /**
     * unix seconds on the chain's clock
     */
    uint64_t valid_until;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UACancelGrant
 */
struct UaCancelGrant {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string bit;
    std::string account;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * The part every `SmartKeyAccount` entry shares: the account (`0x` + 40 hex), the key of it that signs, the lane, the envelope.
 * `key_index` (decimal) is the signer's index in the account; `None`: read from the account (S3).
 */
struct SmartOp {
    KeyRef signer;
    std::optional<std::string> key_index;
    std::string chain;
    std::string account;
    std::string batch;
    Envelope envelope;
};


/**
 * `zether_shield` (`UAShield` on a Zether token): `amount` of the signer's public balance into `to_ua`'s pending balance.
 */
struct ZetherShield {
    KeyRef signer;
    std::string chain;
    std::string token;
    std::string batch;
    std::string to_ua;
    std::string amount;
    Envelope envelope;
};


struct SetMandate {
    KeyRef signer;
    std::string chain;
    /**
     * the contract (`0x` + 40 hex): a token, or a mandate wallet
     */
    std::string contract;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string token;
    std::string delegate;
    std::string max_per_payment;
    std::string max_per_period;
    std::string period_seconds;
    std::string expiry;
    Envelope envelope;
};


struct SetPayee {
    KeyRef signer;
    std::string chain;
    /**
     * the contract (`0x` + 40 hex): a token, or a mandate wallet
     */
    std::string contract;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string token;
    std::string payee;
    bool allowed;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetFeeSplit
 */
struct UaSetFeeSplit {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string relayer_share_ppm;
    std::string treasury;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * The taxed payments of one PQZ holder to list, by its own send counter.
 */
struct PqzTaxSentRequest {
    /**
     * the holder's UA key
     */
    KeyRef signer;
    std::string chain;
    std::string token;
    /**
     * the first counter to read: 0 after a restore, then the last answer's `next`
     */
    uint64_t from;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetCompliance
 */
struct UaSetCompliance {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::vector<std::string> accounts;
    std::vector<std::string> flags;
    std::vector<std::string> until;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * `zether_anon_custody_attest`.
 */
struct ZetherAnonCustodyAttest {
    /**
     * the open set that built the record
     */
    std::string seed;
    /**
     * the member's own key: a UA's or a native EVM one, of the same seed
     */
    KeyRef key;
    std::string chain;
    std::string token;
    std::string msig;
    ZetherAnonCustodyRecord record;
    /**
     * none: the fields are shown and nothing is signed; else what that answer's `shown` said and the member approved
     */
    std::optional<std::string> confirmed;
};


/**
 * `UAPayWithTax` (regulated kinds): the payer's payment and its tax.
 */
struct PayWithTax {
    KeyRef signer;
    std::string chain;
    std::string token;
    std::string to;
    std::string value;
    PayMeta meta;
    uint8_t tax_mode;
    std::string tax;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetListedOnly
 */
struct UaSetListedOnly {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    bool on;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A wrap order (`UAWrapOrder`, CTR-TOK wrap orders): `amount` of the SCaaS token `token` wrapped into `wrapped_token`, at least
 * `min_minted` minted; fills whole (`min_fill` = `amount`).
 */
struct WrapOrder {
    KeyRef signer;
    std::string chain;
    /**
     * the underlying: the order's domain
     */
    std::string token;
    /**
     * a wrapper of the chain profile's list
     */
    std::string wrapped_token;
    std::string amount;
    std::string min_minted;
    std::string min_fill;
    std::string fee;
    std::string relayer;
    std::optional<std::string> destination;
    uint8_t flags;
    std::string batch;
    /**
     * `None`: the lane's floor on the underlying
     */
    std::optional<std::string> nonce;
    uint64_t valid_until;
    /**
     * the client's record that the underlying charges the sender a fee on top of the amount (PWR-0015): set, the request is
     * refused `UnderlyingFeeOnTop` before anything is read, built or signed
     */
    bool underlying_fee_on_top;
};


/**
 * The pool's notes as of a final block.
 */
struct ZetherAnonNotes {
    /**
     * the final block of the last scan (none before the first)
     */
    std::optional<uint64_t> block;
    /**
     * the end of the token's pause as of that block (unix seconds), past or not (none: not paused): while it lasts no note
     * can be withdrawn, and the depositor of a received `CREATOR` note can still revoke it (ZAP-0059)
     */
    std::optional<uint64_t> paused_until;
    std::vector<ZetherAnonNote> notes;
    /**
     * the received hidden credits (ZAP-0053 (3)), by nullifier, read with the Zether account's key
     */
    std::vector<ZetherAnonCredit> credits;
    /**
     * the taxed payments that credit the UA's Zether account (ZPX-0012), read with that account's key as the hidden credits
     */
    std::vector<ZetherAnonTaxCredit> taxed;
    /**
     * the taxed payments made from these notes, by line
     */
    std::vector<ZetherAnonTaxPayment> paid;
    /**
     * `AspListRefused`: the lists of this call, by their place in it, that were dropped (malformed, over the caller's
     * limit, or of no root of the ASP's window); their evidence is taken as not held
     */
    std::vector<uint32_t> asp_refused;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAFreeze
 */
struct UaFreeze {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string account;
    std::string ref_id;
    std::string record_id;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


struct Wrap {
    KeyRef signer;
    std::string chain;
    /**
     * the contract (`0x` + 40 hex): a token, or a mandate wallet
     */
    std::string contract;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string amount;
    /**
     * the client's record that the underlying charges the sender a fee on top of the amount (PWR-0015):
     * set, the request is refused `UnderlyingFeeOnTop` before anything is read, built or signed
     */
    bool underlying_fee_on_top;
    Envelope envelope;
};


/**
 * `pqz_shield` (`UAShield` on a PQZ token): `amount` of the signer's public balance into `to_ua`'s pending window.
 */
struct PqzShield {
    KeyRef signer;
    std::string chain;
    std::string token;
    std::string batch;
    std::string to_ua;
    std::string amount;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UARenounceAdmin
 */
struct UaRenounceAdmin {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * `zether_wrap_shield` (`WrapShield` on a Zether token): wrap `amount_in` of `underlying` and shield it to `to_ua`.
 */
struct ZetherWrapShield {
    KeyRef signer;
    std::string chain;
    std::string token;
    std::string batch;
    std::string underlying;
    std::string amount_in;
    std::string to_ua;
    /**
     * the client's record that the underlying charges the sender a fee on top of the amount (PWR-0015): set, the request is
     * refused `UnderlyingFeeOnTop` before anything is read, built or signed
     */
    bool underlying_fee_on_top;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetDenied
 */
struct UaSetDenied {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::vector<std::string> accounts;
    bool on;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * The ordered cancel of a lane's nonce on ids (a token kind or a mandate wallet).
 */
struct CancelNonce {
    KeyRef signer;
    std::string chain;
    /**
     * the contract (`0x` + 40 hex): a token, or a mandate wallet
     */
    std::string contract;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string lane;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UADisableFeature
 */
struct UaDisableFeature {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string bit;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UACreateInstance
 */
struct UaCreateInstance {
    KeyRef signer;
    std::string chain;
    /**
     * the lane, decimal
     */
    std::string batch;
    std::string target;
    std::string contract_class;
    std::string kind;
    std::string version;
    std::string salt;
    std::string init_call;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    std::optional<std::string> chain_uid;
    Envelope envelope;
};


/**
 * The pool's notes as of a final block.
 */
struct PqzAnonNotes {
    /**
     * the final block of the last scan (none before the first)
     */
    std::optional<uint64_t> block;
    std::vector<PqzAnonNote> notes;
    /**
     * `AspListRefused`: the lists of this call, by their place in it, that were dropped (malformed, over the caller's limit, or of
     * no root of the ASP's window)
     */
    std::vector<uint32_t> asp_refused;
};


/**
 * One copy for its second auditor to open to someone else.
 */
struct PqzSecondAuditorDisclosureRequest {
    PqzSecondAuditorReadRequest entry;
    /**
     * the leg
     */
    uint32_t index;
};


/**
 * A quote the user confirms (spec §13.3); `submit` takes exactly it. Amounts are decimal strings of wei.
 */
struct SubmitQuote {
    /**
     * `Gateway` or `SelfRelay`, never `Auto`
     */
    SubmitPath path;
    /**
     * the payer's address (a self-relay): linked on chain to the subject
     */
    std::optional<std::string> payer;
    /**
     * the self-relay transaction's gas limit: `gas` (with the L1 part of a chain that counts it as gas), cut to the total cap
     * where that is lower (CLI-SDK-0009); 0 on the gateway path, where the holder sends no transaction
     */
    uint64_t gas_limit;
    /**
     * the transaction's regular gas as the chain counts it, no margin on it (EIP-8037; CLI-SDK-0009): what is held to the regular
     * cap (`Limits::max_regular_gas`, else the chain profile's `tx_gas_cap`: EIP-7825 caps the regular gas only); the whole
     * figure where no measured row splits it (the safe side), and `gas_from` then names the estimate or the app's figure
     * as the base; 0 on the gateway path
     */
    uint64_t regular_gas;
    /**
     * what the operation costs in gas, with the margin, on every path (owner 2026-11-19): on a relayed path for the user and
     * the app only, to choose the token fee; it is not sent to the gateway. `None`: unquoted (no figure anywhere)
     */
    std::optional<uint64_t> gas;
    /**
     * where `gas` came from, its base part and its verify part each (owner 2026-11-19, part 3b): the chain's measured rows,
     * a module table, the reference table; the app's figure or a native send's estimate for both
     */
    std::optional<GasSources> gas_from;
    std::string max_fee_per_gas;
    std::string max_priority_fee_per_gas;
    /**
     * the gas limit times the maximum fee, with an L1 data fee beside it. Empty: known only once the proof is made, on a chain
     * whose fee parameters could not be read (`L1Fee::Linea`): `submit` then answers the cost for a second confirmation
     * ([`Op::raised_quote`](crate::op::Op::raised_quote))
     */
    std::string max_cost;
    /**
     * the operation's own fee to its relayer, as signed
     */
    std::string fee_to_relayer;
    /**
     * the gateways the body goes to, by index in the chain profile's list
     */
    std::vector<uint32_t> gateways;
    /**
     * the payer's transaction nonce
     */
    uint64_t tx_nonce;
    /**
     * a self-relay's EIP-2718 type: 2 where the chain's head has a base fee, else 0 (owner 2026-11-18, ruling 3)
     */
    uint8_t tx_type;
};

namespace uniffi {
struct FfiConverterPqzAnonCustodyRecord;
} // namespace uniffi

/**
 * A record of the `msig` a member attests, by its named fields; its form is its role: 1 a deposit, 2 a payment KEM version, 3 a
 * published request. The `msig`, the family and, of a request, the chain and the token are the call's own.
 */
struct PqzAnonCustodyRecord {
    friend uniffi::FfiConverterPqzAnonCustodyRecord;
    /**
     * the deposit as its members prepare it, its `group` set: what the building member's wallet made
     */
    struct kDepositPublic {
        PqzAnonDepositPublic deposit;
    };
    /**
     * the same of a hidden one
     */
    struct kDepositHidden {
        PqzAnonDepositHidden deposit;
    };
    struct kKemVersion {
        uint64_t version;
        std::string kem_pk;
        std::string kem_pk_hash;
    };
    struct kRequest {
        uint32_t seq;
        uint64_t kem_version;
        /**
         * the record's own word: the key's hash, or zero
         */
        std::string kem_pk_hash;
        uint32_t k;
        std::string a_k;
    };
    PqzAnonCustodyRecord(kDepositPublic variant): variant(variant) {}
    PqzAnonCustodyRecord(kDepositHidden variant): variant(variant) {}
    PqzAnonCustodyRecord(kKemVersion variant): variant(variant) {}
    PqzAnonCustodyRecord(kRequest variant): variant(variant) {}

    PqzAnonCustodyRecord(const PqzAnonCustodyRecord &other): variant(other.variant) {}
    PqzAnonCustodyRecord(PqzAnonCustodyRecord &&other): variant(std::move(other.variant)) {}

    PqzAnonCustodyRecord &operator=(const PqzAnonCustodyRecord &other) {
        variant = other.variant;
        return *this;
    }

    PqzAnonCustodyRecord &operator=(PqzAnonCustodyRecord &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kDepositPublic, kDepositHidden, kKemVersion, kRequest> &get_variant() const {
        return variant;
    }

private:
    std::variant<kDepositPublic, kDepositHidden, kKemVersion, kRequest> variant;

    PqzAnonCustodyRecord();
};


/**
 * `review_pqz_scoped_key`: the key of `signer` that `token` reads, registered on `chain`.
 */
struct RegisterPqzScopedKey {
    KeyRef signer;
    std::string chain;
    /**
     * an `OFFCHAIN` token (`0x` + 40 hex): the scope it reads; `None`: the chain's shared scope
     */
    std::optional<std::string> token;
    /**
     * the last block the registry takes the first write in
     */
    uint64_t valid_until_block;
    /**
     * `None`: the writes are given to the caller. A self-relay is `GasUnquoted`, a gateway `SubmitPathNone`
     */
    std::optional<SubmitPath> path;
    /**
     * the holder's word for a token of its own key without the sealed opening ([`AcceptPqzTokenKeyExposure`])
     */
    std::optional<AcceptPqzTokenKeyExposure> accept_token_key_exposure = std::nullopt;
};


/**
 * `pqz_anon_withdraw`: a payout of a note, the rest its change.
 */
struct PqzAnonWithdraw {
    /**
     * the pool and the UA whose note it is; its `asp` stays empty: the lists are the last scan's
     */
    PqzAnonScanRequest scan;
    PqzAnonNoteId note;
    /**
     * the live note's leaf as the note list showed it ([`super::scan::PqzAnonNote`]): the one this payout is of. Once a spend moved
     * the note on, the same request is `Argument`, never a second payment from its change (PQP-0092)
     */
    uint32_t position;
    PqzAnonPayout payout;
    std::string amount;
    PqzAnonCarrier by;
    /**
     * under `CREATOR`: whom the change pays; none: the wallet itself
     */
    std::optional<AnonPayee> payee;
    std::optional<AnonPayeeTerms> confirmed;
    /**
     * the change that payee receives, when the person chose it (PQP-0093)
     */
    std::optional<std::string> change;
    /**
     * the blocks from the head to its `validUntilBlock`
     */
    uint64_t valid_blocks;
    /**
     * a second auditor for a hidden payout alone ([`PqzSecondAuditor`]; none: none, and the SDK never proposes one), reviewed first by
     * [`Confidential::pqz_pool_withdraw_second_auditor_review`]. `SecondAuditorFormUnsupported` with a public one. A next attempt keeps
     * it, its reference too
     */
    std::optional<PqzSecondAuditor> second_auditor = std::nullopt;
};


/**
 * A taxed payment from a note of the PQZ pool: [`Confidential::pqz_anon_tax_review`].
 */
struct PqzAnonTaxPay {
    /**
     * the pool and the UA whose note it is; its `asp` stays empty, as a withdraw's
     */
    PqzAnonScanRequest scan;
    PqzAnonNoteId note;
    /**
     * the live note's leaf as the note list showed it, as a withdraw's
     */
    uint32_t position;
    /**
     * the caller's id of this payment, one for every try of it: the seller's side is read once under it
     */
    std::string payment;
    PqzAnonTaxTerms terms;
    /**
     * who sends step A and, at the fees it fixes, what follows. The own account pays itself no fee: `fee_b` "0", no hidden fee
     */
    PqzAnonCarrier by;
    /**
     * under `CREATOR`: whom the change pays; none: the wallet itself
     */
    std::optional<AnonPayee> payee;
    std::optional<AnonPayeeTerms> confirmed;
    /**
     * the change that payee receives, when the person chose it
     */
    std::optional<std::string> change;
    /**
     * the blocks from the head to step A's `validUntilBlock`, and from there to the taxed step B's
     */
    uint64_t valid_blocks;
    uint64_t after_blocks;
    /**
     * other sellers to ask about in the seller's read, as [`crate::PqzTaxPayment::read_with`]
     */
    std::vector<std::string> read_with;
    /**
     * read by the agreement of three nodes or more even with a node of the user's own: what an envelope to an `msig` needs
     */
    bool read_agreed;
    /**
     * the operations `PayIdPaid` named, once the person saw them and goes on
     */
    std::vector<std::string> paid_confirmed;
    /**
     * the review shows how many deposits can have funded the payment where they are fewer than this; none: 10
     */
    std::optional<uint64_t> least_deposits;
    /**
     * a second auditor for this payment alone, `0x` + 64 hex (none: none, and the SDK never proposes one). The review says everything of
     * it (`secondAuditor.…`) and its one confirmation is for that too; the reference is the payment's own
     */
    std::optional<std::string> second_auditor = std::nullopt;
};


/**
 * What `UserProfile::sdk` takes: the chain profiles, the passkey RP ID, the module gas tables, the limits (`None` the
 * profiles'; the profile's settings only lower them); the runtime is the `Sdk`'s own and the clock the device's (as
 * `BindingConfig`).
 */
struct ProfileSdkConfig {
    std::vector<ChainProfile> chain_profiles;
    std::optional<std::string> rp_id;
    std::vector<GasTable> gas_tables;
    std::optional<Limits> limits;
};


/**
 * `pqz_anon_ragequit_prove`: the owner's half of a cooperative exit.
 */
struct PqzAnonRagequitProve {
    PqzAnonScanRequest scan;
    PqzAnonNoteId note;
    PqzAnonRagequitTerms confirmed;
    uint64_t valid_blocks;
};


/**
 * The next transaction of a taxed payment whose step A was sent: [`Confidential::pqz_anon_tax_continue`].
 */
struct PqzAnonTaxContinue {
    PqzAnonScanRequest scan;
    /**
     * the nullifier step A spent
     */
    std::string nullifier;
    std::string payment;
    /**
     * the seller, `0x` + 64 hex
     */
    std::string payee;
    /**
     * none: the sender that was confirmed
     */
    std::optional<PqzAnonOwedBy> by;
    /**
     * the blocks from the head to its `validUntilBlock` where the confirmed one is past
     */
    uint64_t valid_blocks;
    /**
     * another split, class, fee or reference than confirmed, or, where the kept payment is lost, all of it again. It is shown and waits
     */
    std::optional<PqzAnonTaxTerms> terms;
    /**
     * pay the seller by the plain step B, no tax paid by it: the person's own choice, never the SDK's
     */
    bool untaxed;
    std::vector<std::string> read_with;
    bool read_agreed;
};


/**
 * `pqz_anon_ragequit`: a note's whole live value back to the account that deposited it.
 */
struct PqzAnonRagequit {
    /**
     * the depositor's pool; its `asp` stays empty
     */
    PqzAnonScanRequest scan;
    /**
     * the depositor's key: it signs the operation; an `msig`'s slots do, and its members on other devices take
     * [`Confidential::pqz_anon_ragequit_prove`]'s handoff instead
     */
    KeyRef key;
    PqzAnonNoteId note;
    /**
     * the note's value the person confirmed
     */
    std::string value;
    /**
     * a credit of the depositor's own PQZ account, else public units
     */
    bool hidden;
    /**
     * the blocks from the head to its `validUntilBlock`
     */
    uint64_t valid_blocks;
    /**
     * the user's own native account that sends it, in place of a gateway (PQP-0093 "The own account"): the chain shows it beside the
     * depositor and this exit for good
     */
    std::optional<std::string> own_account;
    /**
     * the confirmation that names that account
     */
    std::optional<ConfirmPayerLink> own_link;
};


/**
 * A binding's configuration (spec §4): the chain profiles, the passkey RP ID, the limits, the module gas tables; the runtime is the
 * SDK's own (`RuntimeChoice::Own`) and the clock the device's. `expect_api` and `need_features` are the binding's load check
 * (spec §16.3): the `api_version` it was generated against and the feature bits it needs; the opening refuses another
 * library with `AbiMismatch`.
 */
struct BindingConfig {
    uint32_t expect_api;
    uint64_t need_features;
    std::vector<ChainProfile> chain_profiles;
    std::optional<std::string> rp_id;
    Limits limits;
    std::vector<GasTable> gas_tables;
};


/**
 * `pqz_anon_ragequit_sign`: the depositor's half.
 */
struct PqzAnonRagequitSign {
    /**
     * the depositor's own pool
     */
    PqzAnonScanRequest scan;
    KeyRef key;
    PqzAnonRagequitHandoff handoff;
    /**
     * the value the depositor confirmed
     */
    std::string value;
    /**
     * as [`PqzAnonRagequit::own_account`]
     */
    std::optional<std::string> own_account;
    std::optional<ConfirmPayerLink> own_link;
};


/**
 * `pqz_anon_custody_attest`.
 */
struct PqzAnonCustodyAttest {
    /**
     * the open set that built the record
     */
    std::string seed;
    /**
     * the member's own key: a UA's or a native EVM one, of the same seed
     */
    KeyRef key;
    std::string chain;
    std::string token;
    std::string msig;
    PqzAnonCustodyRecord record;
    /**
     * none: the fields are shown and nothing is signed; else what that answer's `shown` said and the member approved
     */
    std::optional<std::string> confirmed;
};


/**
 * `pqz_anon_custody_check`.
 */
struct PqzAnonCustodyCheck {
    std::string seed;
    std::string chain;
    std::string token;
    std::string msig;
    /**
     * the record this device is asked to approve, a deposit with the payee it is shown
     */
    PqzAnonCustodyRecord record;
    PqzAnonCustodyAttestation attestation;
    /**
     * of a payment KEM version alone: this cosigner approves it, so the attestation is kept, sealed: what a later published
     * request of the version is held to
     */
    bool approve;
};


/**
 * A native send as the user reviews it: the transaction's fields and the quote; `submit_native_send` signs exactly these.
 */
struct NativeQuote {
    KeyRef key;
    std::string chain;
    std::string from;
    std::string to;
    std::string value;
    std::string data;
    SubmitQuote quote;
    /**
     * the sender's code is an EIP-7702 designator (`0xef0100…`, the account's delegation mark, T9): the send is the EOA's own
     * transaction and stays allowed; the app can warn (owner 2026-11-18, ruling 5)
     */
    bool delegated;
};

namespace uniffi {
struct FfiConverterAnonExclusionValue;
} // namespace uniffi

/**
 * An exclusion as the holder confirms it, as `AnonExclusion`.
 */
struct AnonExclusionValue {
    friend uniffi::FfiConverterAnonExclusionValue;
    /**
     * the holder's own transaction: `Wallet::submit_native_send` of `quote`, once `review` is confirmed
     */
    struct kDirect {
        std::vector<ReviewField> review;
        NativeQuote quote;
    };
    /**
     * the router's entry: `Op::quote` and `Op::submit`
     */
    struct kRouter {
        std::shared_ptr<Prepared> v1;
    };
    AnonExclusionValue(kDirect variant): variant(variant) {}
    AnonExclusionValue(kRouter variant): variant(variant) {}

    AnonExclusionValue(const AnonExclusionValue &other): variant(other.variant) {}
    AnonExclusionValue(AnonExclusionValue &&other): variant(std::move(other.variant)) {}

    AnonExclusionValue &operator=(const AnonExclusionValue &other) {
        variant = other.variant;
        return *this;
    }

    AnonExclusionValue &operator=(AnonExclusionValue &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kDirect, kRouter> &get_variant() const {
        return variant;
    }

private:
    std::variant<kDirect, kRouter> variant;

    AnonExclusionValue();
};


namespace uniffi {
    struct FfiConverterAccount;
} // namespace uniffi

/**
 * Accounts (spec §7).
 */
struct Account {
    friend uniffi::FfiConverterAccount;

    Account() = delete;

    Account(Account &&) = delete;

    Account &operator=(const Account &) = delete;
    Account &operator=(Account &&) = delete;

    ~Account();
    std::vector<AccountInfo> accounts_blocking(const std::string &seed, std::shared_ptr<CancelToken> cancel);
    AccountInfo add_native_blocking(const AddNative &req, std::shared_ptr<CancelToken> cancel);
    AccountInfo add_ua_blocking(const AddUa &req, std::shared_ptr<CancelToken> cancel);
    AccountInfo add_watch_blocking(const AddWatch &req, std::shared_ptr<CancelToken> cancel);
    KeyRef create_passkey_key_blocking(const CreatePasskeyKey &req, std::shared_ptr<CancelToken> cancel);
    KeyRef create_se_key_blocking(const CreateSeKey &req, std::shared_ptr<CancelToken> cancel);
    std::vector<AccountInfo> marks_blocking(const std::string &seed, const std::string &chain, std::shared_ptr<CancelToken> cancel);
    MsigState msig_state_blocking(const std::string &chain, const std::string &ua, std::shared_ptr<CancelToken> cancel);
    uint32_t next_account_blocking(const std::string &seed, std::shared_ptr<CancelToken> cancel);
    std::vector<std::string> pqz_decoy_candidates_blocking(const std::string &chain, std::shared_ptr<CancelToken> cancel);
    PqzScopedKeyRegistration pqz_scoped_key_registration_blocking(const std::string &id, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<RegistryWrite> prepare_accept_membership_blocking(const AcceptMembership &req, std::shared_ptr<CancelToken> cancel);
    NativeQuote prepare_complete_recovery_blocking(KeyRef key, const std::string &chain, const std::string &account, const SubjectKeyArgs &new_key, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_initiate_recovery_blocking(const SmartOp &op, const std::string &account, const SubjectKeyArgs &new_key, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<RegistryWrite> prepare_kem_repair_blocking(KeyRef key, const std::string &chain, KeyRef payer, std::shared_ptr<CancelToken> cancel);
    std::vector<std::shared_ptr<RegistryWrite>> prepare_msig_register_blocking(const MsigRegister &req, std::shared_ptr<CancelToken> cancel);
    std::vector<std::shared_ptr<RegistryWrite>> prepare_register_blocking(const std::shared_ptr<UnsignedRegistration> &reviewed, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<RegistryWrite> prepare_set_kem_key_blocking(KeyRef key, const std::string &chain, uint64_t version, KeyRef payer, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_smart_add_key_blocking(const SmartOp &op, const SubjectKeyArgs &key, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_smart_cancel_nonce_blocking(const SmartOp &op, const std::string &lane, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_smart_cancel_recovery_blocking(const SmartOp &op, std::shared_ptr<CancelToken> cancel);
    NativeQuote prepare_smart_deploy_blocking(KeyRef key, const std::string &chain, const std::string &factory, const SubjectKeyArgs &first_key, const std::string &guardian, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_smart_execute_blocking(const SmartOp &op, SmartCall call, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_smart_remove_key_blocking(const SmartOp &op, const std::string &index, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_smart_rotate_key_blocking(const SmartOp &op, const std::string &index, const SubjectKeyArgs &key, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_smart_set_guardian_blocking(const SmartOp &op, const std::string &guardian, std::shared_ptr<CancelToken> cancel);
    std::vector<std::shared_ptr<RegistryWrite>> prepare_submit_registration_blocking(const RegistrationBlob &blob, const std::string &chain, const std::string &expected_ua, KeyRef payer, std::shared_ptr<CancelToken> cancel);
    MsigUpdatePlan prepare_update_msig_blocking(const UpdateMsig &req, std::shared_ptr<CancelToken> cancel);
    std::optional<SubmitQuote> quote_registry_write_blocking(const std::shared_ptr<RegistryWrite> &write, std::shared_ptr<CancelToken> cancel);
    std::string register_target_blocking(const std::string &chain, uint16_t kind, std::shared_ptr<CancelToken> cancel);
    RegistrationBlob registration_blob_blocking(KeyRef key, const RegisterAttrs &attrs, std::shared_ptr<CancelToken> cancel);
    RegistrationState registration_of_blocking(const std::string &chain, const std::string &ua, std::shared_ptr<CancelToken> cancel);
    std::vector<AccountInfo> restore_blocking(const Restore &req, std::shared_ptr<CancelToken> cancel);
    PqzScopedKeyReview review_pqz_scoped_key_blocking(const RegisterPqzScopedKey &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<UnsignedRegistration> review_register_blocking(const Register &req, std::shared_ptr<CancelToken> cancel);
    PqzScopedKeyRegistration sign_pqz_scoped_key_blocking(const RegisterPqzScopedKey &req, const PqzScopedKeyReview &review, std::shared_ptr<CancelToken> cancel);
    bool signs_blocking(const std::string &seed, const std::string &id, std::shared_ptr<CancelToken> cancel);
    std::string submit_registry_write_blocking(const std::shared_ptr<RegistryWrite> &write, const SubmitQuote &quote, std::shared_ptr<CancelToken> cancel);
    UaLine ua_line_blocking(const std::string &chain, const std::string &ua, std::shared_ptr<CancelToken> cancel);

    private:
    Account(const Account &);

    Account(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};


namespace uniffi {
    struct FfiConverterAdmin;
} // namespace uniffi

/**
 * Governance and admin rows (spec §11).
 */
struct Admin {
    friend uniffi::FfiConverterAdmin;

    Admin() = delete;

    Admin(Admin &&) = delete;

    Admin &operator=(const Admin &) = delete;
    Admin &operator=(Admin &&) = delete;

    ~Admin();
    std::shared_ptr<Prepared> admin_ua_accept_admin_blocking(const UaAcceptAdmin &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_approve_dex_release_blocking(const UaApproveDexRelease &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_approve_release_blocking(const UaApproveRelease &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_approve_token_release_blocking(const UaApproveTokenRelease &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_cancel_grant_blocking(const UaCancelGrant &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_cancel_nonce_blocking(const UaCancelNonce &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_cancel_nonce_for_blocking(const UaCancelNonceFor &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_cancel_rate_blocking(const UaCancelRate &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_create_dex_blocking(const UaCreateDex &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_create_instance_blocking(const UaCreateInstance &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_create_token_blocking(const UaCreateToken &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_deprecate_dex_blocking(const UaDeprecateDex &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_deprecate_release_blocking(const UaDeprecateRelease &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_deprecate_token_blocking(const UaDeprecateToken &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_disable_auditor_blocking(const UaDisableAuditor &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_disable_feature_blocking(const UaDisableFeature &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_disable_wrap_blocking(const UaDisableWrap &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_enable_auditor_blocking(const UaEnableAuditor &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_enable_feature_blocking(const UaEnableFeature &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_enrol_auditor_key_blocking(const UaEnrolAuditorKey &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_execute_rate_blocking(const UaExecuteRate &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_force_transfer_blocking(const UaForceTransfer &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_freeze_blocking(const UaFreeze &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_grant_role_blocking(const UaGrantRole &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_mint_blocking(const UaMint &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_mint_to_ua_blocking(const UaMintToUa &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_operator_transfer_blocking(const UaOperatorTransfer &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_pause_blocking(const UaPause &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_pqz_cancel_verifier_blocking(const UaPqzCancelVerifier &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_pqz_revoke_verifier_blocking(const UaPqzRevokeVerifier &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_pqz_set_verifier_blocking(const UaPqzSetVerifier &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_propose_rate_blocking(const UaProposeRate &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_publish_class_env_blocking(const UaPublishClassEnv &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_publish_dex_env_blocking(const UaPublishDexEnv &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_publish_token_env_blocking(const UaPublishTokenEnv &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_record_order_blocking(const UaRecordOrder &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_renounce_admin_blocking(const UaRenounceAdmin &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_renounce_role_blocking(const UaRenounceRole &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_retire_conf_tax_class_blocking(const UaRetireConfTaxClass &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_revoke_approval_blocking(const UaRevokeApproval &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_revoke_order_blocking(const UaRevokeOrder &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_revoke_role_blocking(const UaRevokeRole &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_allowed_blocking(const UaSetAllowed &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_auditor_key_blocking(const UaSetAuditorKey &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_auditor_ua_blocking(const UaSetAuditorUa &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_chain_entries_blocking(const UaSetChainEntries &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_class_kind_enabled_blocking(const UaSetClassKindEnabled &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_compliance_blocking(const UaSetCompliance &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_conf_fee_floors_blocking(const UaSetConfFeeFloors &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_conf_min_amt_blocking(const UaSetConfMinAmt &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_conf_tax_account_blocking(const UaSetConfTaxAccount &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_conf_tax_class_blocking(const UaSetConfTaxClass &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_denied_blocking(const UaSetDenied &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_exchange_target_blocking(const UaSetExchangeTarget &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_fee_split_blocking(const UaSetFeeSplit &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_grant_blocking(const UaSetGrant &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_group_auditor_blocking(const UaSetGroupAuditor &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_kyc_provider_blocking(const UaSetKycProvider &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_listed_only_blocking(const UaSetListedOnly &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_market_blocking(const UaSetMarket &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_max_supply_blocking(const UaSetMaxSupply &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_max_wrap_supply_blocking(const UaSetMaxWrapSupply &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_proof_store_blocking(const UaSetProofStore &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_tax_account_of_blocking(const UaSetTaxAccountOf &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_tax_rate_blocking(const UaSetTaxRate &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_tax_recipient_blocking(const UaSetTaxRecipient &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_token_kind_enabled_blocking(const UaSetTokenKindEnabled &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_ua_auditor_blocking(const UaSetUaAuditor &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_ua_auditor_group_blocking(const UaSetUaAuditorGroup &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_verifier_fee_blocking(const UaSetVerifierFee &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_wrap_limits_blocking(const UaSetWrapLimits &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_set_wrap_member_blocking(const UaSetWrapMember &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_transfer_admin_blocking(const UaTransferAdmin &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_unfreeze_blocking(const UaUnfreeze &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> admin_ua_unpause_blocking(const UaUnpause &req, std::shared_ptr<CancelToken> cancel);
    /**
     * A creation's CREATE3 addresses (`scaas-ua` `create3_address`).
     */
    Create3Preview create3_address(const std::string &factory, const std::string &creator_id, uint16_t contract_class, uint16_t kind, const std::string &salt);
    FreezeRecord freeze_record_blocking(const std::string &chain, const std::string &token, const std::string &account, std::shared_ptr<CancelToken> cancel);
    std::vector<DelaySentence> governance_delay_blocking(const std::string &chain, const std::string &token, uint16_t bit, std::optional<HolderKind> holder, std::shared_ptr<CancelToken> cancel);
    std::optional<std::string> operator_ref_blocking(const std::string &chain, const std::string &token, const std::string &account, std::shared_ptr<CancelToken> cancel);
    std::optional<OrderRecord> order_record_blocking(const std::string &chain, const std::string &token, const std::string &record_id, std::shared_ptr<CancelToken> cancel);
    PauseRecord pause_record_blocking(const std::string &chain, const std::string &token, std::shared_ptr<CancelToken> cancel);
    std::vector<std::string> power_sentences_blocking(uint16_t bit, std::shared_ptr<CancelToken> cancel);
    AnonExclusion pqz_anon_exclude_blocking(const PqzAnonExclude &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> pqz_anon_post_asp_root_blocking(const PqzAnonPostAspRoot &req, std::shared_ptr<CancelToken> cancel);
    std::string sign_pqz_auditor_consent_blocking(const AuditorConsent &req, std::shared_ptr<CancelToken> cancel);
    SignedRescue sign_rescue_vault_blocking(const RescueVault &req, std::shared_ptr<CancelToken> cancel);
    std::string sign_zether_auditor_consent_blocking(const AuditorConsent &req, std::shared_ptr<CancelToken> cancel);
    std::string sign_zether_auditor_list_consent_blocking(const AuditorListConsent &req, std::shared_ptr<CancelToken> cancel);
    LegRecord wrap_leg_blocking(const std::string &chain, const std::string &token, const std::string &underlying, std::shared_ptr<CancelToken> cancel);
    AnonExclusion zether_anon_exclude_blocking(const ZetherAnonExclude &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> zether_anon_set_asp_root_blocking(const ZetherAnonSetAspRoot &req, std::shared_ptr<CancelToken> cancel);

    private:
    Admin(const Admin &);

    Admin(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};


namespace uniffi {
    struct FfiConverterAnonReceive;
} // namespace uniffi

/**
 * A receive call planned and not signed: an opaque value of this process, submitted once.
 */
struct AnonReceive {
    friend uniffi::FfiConverterAnonReceive;

    AnonReceive() = delete;

    AnonReceive(AnonReceive &&) = delete;

    AnonReceive &operator=(const AnonReceive &) = delete;
    AnonReceive &operator=(AnonReceive &&) = delete;

    ~AnonReceive();
    AnonReceiveCall call();
    /**
     * The id its steps' owed record is kept under.
     */
    std::string group();
    /**
     * The rows of the registry write the first step sends.
     */
    std::vector<ReviewField> review();
    /**
     * The steps left, the first the one a submit signs.
     */
    std::vector<AnonReceiveStep> steps();
    std::vector<AnonReceiveTerm> terms();

    private:
    AnonReceive(const AnonReceive &);

    AnonReceive(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};


namespace uniffi {
    struct FfiConverterCancelToken;
} // namespace uniffi

/**
 * A cancel token (spec §16.1): cancelled from another thread, the call returns `Cancelled` at once and its work goes on on
 * the SDK's runtime, the effect of a dropped future (spec §13.4).
 */
struct CancelToken {
    friend uniffi::FfiConverterCancelToken;

    CancelToken() = delete;

    CancelToken(CancelToken &&) = delete;

    CancelToken &operator=(const CancelToken &) = delete;
    CancelToken &operator=(CancelToken &&) = delete;

    ~CancelToken();
    static std::shared_ptr<CancelToken> init();
    void cancel();
    bool is_cancelled();

    private:
    CancelToken(const CancelToken &);

    CancelToken(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};


namespace uniffi {
    struct FfiConverterConfidential;
} // namespace uniffi

/**
 * Zether and PQZ (spec §9).
 */
struct Confidential {
    friend uniffi::FfiConverterConfidential;

    Confidential() = delete;

    Confidential(Confidential &&) = delete;

    Confidential &operator=(const Confidential &) = delete;
    Confidential &operator=(Confidential &&) = delete;

    ~Confidential();
    std::vector<uint8_t> pqz_anon_audit_export_blocking(const PqzAnonAuditRequest &req, std::shared_ptr<CancelToken> cancel);
    PqzAnonAudit pqz_anon_audit_import_blocking(const PqzAnonAuditRequest &req, const std::vector<uint8_t> &exported, std::shared_ptr<CancelToken> cancel);
    PqzAnonAudit pqz_anon_audit_scan_blocking(const PqzAnonAuditRequest &req, std::shared_ptr<CancelToken> cancel);
    PqzAnonAvailability pqz_anon_availability_blocking(const std::string &chain, const std::string &token, std::shared_ptr<CancelToken> cancel);
    PqzAnonCustodyAttested pqz_anon_custody_attest_blocking(const PqzAnonCustodyAttest &req, std::shared_ptr<PqzAnonViewKey> from, std::shared_ptr<CancelToken> cancel);
    PqzAnonCustody pqz_anon_custody_check_blocking(const PqzAnonCustodyCheck &req, std::shared_ptr<PqzAnonViewKey> from, std::shared_ptr<CancelToken> cancel);
    PqzAnonVersions pqz_anon_dedications_confirm_blocking(const AnonReceiveRequest &req, const std::vector<AnonDedication> &entries, std::shared_ptr<CancelToken> cancel);
    PqzAnonStepTwo pqz_anon_deposit_complete_blocking(const PqzAnonScanRequest &req, uint64_t deposit_no, uint64_t valid_until_block, std::optional<std::string> own_account, std::optional<ConfirmPayerLink> own_link, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> pqz_anon_deposit_hidden_blocking(const PqzAnonDepositHidden &req, std::shared_ptr<CancelToken> cancel);
    PqzAnonGroupDepositHidden pqz_anon_deposit_hidden_propose_blocking(const PqzAnonDepositHidden &req, bool told, std::shared_ptr<PqzAnonViewKey> from, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> pqz_anon_deposit_public_blocking(const PqzAnonDepositPublic &req, std::shared_ptr<CancelToken> cancel);
    PqzAnonGroupDepositPublic pqz_anon_deposit_public_propose_blocking(const PqzAnonDepositPublic &req, bool told, std::shared_ptr<PqzAnonViewKey> from, std::shared_ptr<CancelToken> cancel);
    PqzAnonNote pqz_anon_import_opening_blocking(const PqzAnonScanRequest &req, const std::string &opening, std::shared_ptr<CancelToken> cancel);
    PqzAnonLinkAgain pqz_anon_link_proof_blocking(const PqzAnonScanRequest &req, const std::string &nullifier, std::shared_ptr<CancelToken> cancel);
    PqzAnonNotes pqz_anon_notes_blocking(const PqzAnonScanRequest &req, std::shared_ptr<CancelToken> cancel);
    AnonPayeeTerms pqz_anon_payee_terms_blocking(const std::string &chain, const std::string &token, AnonPayee payee, std::shared_ptr<CancelToken> cancel);
    void pqz_anon_payout_attach_blocking(const std::string &op, const PqzAnonRequestAuth &auth, std::shared_ptr<CancelToken> cancel);
    PqzAnonRequestAuth pqz_anon_payout_auth_blocking(const PqzAnonScanRequest &req, const PqzAnonPayoutHandoff &handoff, const PqzAnonRequestReview &review, std::shared_ptr<CancelToken> cancel);
    PqzAnonPayoutHandoff pqz_anon_payout_handoff_blocking(const std::string &op, std::shared_ptr<CancelToken> cancel);
    PqzAnonRequestReview pqz_anon_payout_review_blocking(const PqzAnonScanRequest &req, const PqzAnonPayoutHandoff &handoff, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<AnonReceive> pqz_anon_publish_kem_blocking(const AnonReceiveRequest &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<AnonReceive> pqz_anon_publish_request_blocking(const AnonReceiveRequest &req, std::shared_ptr<CancelToken> cancel);
    std::string pqz_anon_published_request_blocking(const std::string &chain, const std::string &payee, const std::string &token, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> pqz_anon_ragequit_blocking(const PqzAnonRagequit &req, std::shared_ptr<CancelToken> cancel);
    PqzAnonRagequitHandoff pqz_anon_ragequit_prove_blocking(const PqzAnonRagequitProve &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> pqz_anon_ragequit_sign_blocking(const PqzAnonRagequitSign &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<AnonReceive> pqz_anon_receive_next_blocking(const AnonReceiveRequest &req, const std::string &group, std::shared_ptr<CancelToken> cancel);
    std::vector<AnonOwed> pqz_anon_receive_owed_blocking(const AnonReceiveRequest &req, std::shared_ptr<CancelToken> cancel);
    std::optional<SubmitQuote> pqz_anon_receive_quote_blocking(const std::shared_ptr<AnonReceive> &plan, std::shared_ptr<CancelToken> cancel);
    std::optional<AnonReceived> pqz_anon_receive_resume_blocking(const AnonReceiveRequest &req, const std::string &group, std::shared_ptr<CancelToken> cancel);
    AnonReceived pqz_anon_receive_submit_blocking(const std::shared_ptr<AnonReceive> &plan, std::optional<SubmitQuote> quote, const std::vector<AnonReceiveTerm> &terms, std::shared_ptr<CancelToken> cancel);
    PqzAnonNotes pqz_anon_replay_blocking(const PqzAnonScanRequest &req, std::shared_ptr<CancelToken> cancel);
    PqzAnonRequestAuth pqz_anon_request_auth_blocking(const PqzAnonScanRequest &req, const PqzAnonHandoff &handoff, const PqzAnonRequestReview &review, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<AnonReceive> pqz_anon_request_blocking(const AnonReceiveRequest &req, std::shared_ptr<CancelToken> cancel);
    PqzAnonRequestReview pqz_anon_request_review_blocking(const PqzAnonScanRequest &req, const PqzAnonHandoff &handoff, std::shared_ptr<CancelToken> cancel);
    std::string pqz_anon_resend_opening_blocking(const PqzAnonScanRequest &req, PqzAnonNoteId at, std::shared_ptr<CancelToken> cancel);
    PqzAnonNotes pqz_anon_scan_blocking(const PqzAnonScanRequest &req, std::shared_ptr<CancelToken> cancel);
    void pqz_anon_tax_confirm_blocking(const PqzAnonScanRequest &scan, const std::string &payment, const std::string &payee, const std::string &confirm, std::shared_ptr<CancelToken> cancel);
    PqzAnonTaxNext pqz_anon_tax_continue_blocking(const PqzAnonTaxContinue &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> pqz_anon_tax_pay_blocking(const std::shared_ptr<PqzAnonTaxReview> &review, bool one_deposit, std::shared_ptr<CancelToken> cancel);
    PqzTaxReread pqz_anon_tax_reread_blocking(const PqzAnonScanRequest &scan, const std::string &payment, const std::string &payee, std::optional<std::string> fee_payee, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<PqzAnonTaxReview> pqz_anon_tax_review_blocking(const PqzAnonTaxPay &req, std::shared_ptr<CancelToken> cancel);
    PqzAnonVersions pqz_anon_versions_blocking(const AnonReceiveRequest &req, std::shared_ptr<CancelToken> cancel);
    void pqz_anon_view_dedications_confirm_blocking(const std::shared_ptr<PqzAnonViewKey> &view, const std::vector<AnonDedication> &entries, std::shared_ptr<CancelToken> cancel);
    PqzAnonNote pqz_anon_view_import_opening_blocking(const std::shared_ptr<PqzAnonViewKey> &view, const std::string &token, const std::string &opening, std::shared_ptr<CancelToken> cancel);
    void pqz_anon_view_key_check_confirm_blocking(const std::shared_ptr<PqzAnonViewKey> &view, const std::string &check, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<SecretBytes> pqz_anon_view_key_export_blocking(const PqzAnonViewScope &scope, std::shared_ptr<PqzAnonViewKey> from, const std::string &check, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<PqzAnonViewKey> pqz_anon_view_key_import_blocking(const std::shared_ptr<SecretBytes> &bytes, const PqzAnonViewScope &scope, bool told, std::shared_ptr<CancelToken> cancel);
    /**
     * The notice to show before an import of `scope`'s view key: the nodes learn which UA this device watches. Asks nothing.
     */
    std::string pqz_anon_view_key_import_notice(const PqzAnonViewScope &scope);
    PqzAnonViewExport pqz_anon_view_key_terms_blocking(const PqzAnonViewScope &scope, std::shared_ptr<PqzAnonViewKey> from, std::shared_ptr<CancelToken> cancel);
    PqzAnonNotes pqz_anon_view_notes_blocking(const std::shared_ptr<PqzAnonViewKey> &view, const std::string &token, std::shared_ptr<CancelToken> cancel);
    std::string pqz_anon_view_request_blocking(const std::shared_ptr<PqzAnonViewKey> &view, const std::string &token, uint64_t version, std::optional<uint32_t> k, bool hidden_payout, std::shared_ptr<CancelToken> cancel);
    PqzAnonNotes pqz_anon_view_scan_blocking(const std::shared_ptr<PqzAnonViewKey> &view, const std::string &token, std::optional<PqzAnonAspLists> asp, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> pqz_anon_withdraw_blocking(const PqzAnonWithdraw &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> pqz_anon_withdraw_next_blocking(const std::string &op, std::optional<PqzAnonCarrier> by, std::shared_ptr<CancelToken> cancel);
    PqzAnonOwed pqz_anon_withdraw_owed_blocking(const PqzAnonScanRequest &req, const std::string &nullifier, PqzAnonOwedBy by, uint64_t valid_blocks, std::shared_ptr<CancelToken> cancel);
    std::vector<PqzAnonRelayer> pqz_anon_withdraw_relayers_blocking(const PqzAnonScanRequest &req, bool hidden, std::shared_ptr<CancelToken> cancel);
    PqzAnonWithdrawState pqz_anon_withdraw_state_blocking(const std::string &op, std::shared_ptr<CancelToken> cancel);
    PqzAuditRead pqz_audit_read_blocking(const PqzAuditReadRequest &r, std::shared_ptr<CancelToken> cancel);
    PqzBalanceAll pqz_balance_all_blocking(const PqzBalanceRequest &r, std::shared_ptr<CancelToken> cancel);
    PqzBalance pqz_balance_blocking(const PqzBalanceRequest &r, std::shared_ptr<CancelToken> cancel);
    InvoiceOffer pqz_invoice_offer_blocking(const std::string &chain, const std::string &buyer, const IssuedInvoice &invoice, std::shared_ptr<CancelToken> cancel);
    PqzSecondReview pqz_pool_withdraw_second_auditor_review_blocking(const PqzAnonWithdraw &req, std::shared_ptr<CancelToken> cancel);
    PqzReceivedPage pqz_received_blocking(const PqzReceivedRequest &r, std::shared_ptr<CancelToken> cancel);
    PqzSecondAuditorDisclosure pqz_second_auditor_disclose_blocking(const PqzSecondAuditorDisclosureRequest &r, std::shared_ptr<CancelToken> cancel);
    PqzSecondAuditorList pqz_second_auditor_list_blocking(const PqzSecondAuditorListRequest &r, std::shared_ptr<CancelToken> cancel);
    PqzSecondAuditorRead pqz_second_auditor_read_blocking(const PqzSecondAuditorReadRequest &r, std::shared_ptr<CancelToken> cancel);
    void pqz_tax_confirm_blocking(KeyRef signer, const std::string &payment, const std::string &payee, const std::string &confirm, std::shared_ptr<CancelToken> cancel);
    PqzTaxReview pqz_tax_fit_blocking(const PqzTaxPayment &r, std::shared_ptr<CancelToken> cancel);
    IssuedInvoice pqz_tax_invoice_blocking(const PqzTaxInvoiceRequest &r, std::shared_ptr<CancelToken> cancel);
    CheckedInvoice pqz_tax_invoice_check_blocking(const std::string &chain, const std::string &buyer, const IssuedInvoice &invoice, std::shared_ptr<CancelToken> cancel);
    PqzTaxReceivedPage pqz_tax_received_blocking(const PqzReceivedRequest &r, std::shared_ptr<CancelToken> cancel);
    PqzTaxReread pqz_tax_reread_blocking(KeyRef signer, const std::string &payment, const std::string &payee, std::optional<std::string> fee_payee, std::shared_ptr<CancelToken> cancel);
    TaxSellerMatch pqz_tax_seller_match_blocking(const TaxReceived &received, const TaxInvoice &invoice, std::optional<TaxOpened> opened, std::shared_ptr<CancelToken> cancel);
    PqzTaxSent pqz_tax_sent_blocking(const PqzTaxSentRequest &r, std::shared_ptr<CancelToken> cancel);
    PqzSecondReview pqz_transfer_second_auditor_review_blocking(const PqzTransferMulti &r, bool compact, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_pqz_owner_roll_over_blocking(const PqzOwnerRollOver &r, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_pqz_prepare_acc_blocking(const PqzAccountOp &r, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_pqz_roll_over_blocking(const PqzAccountOp &r, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_pqz_shield_blocking(const PqzShield &r, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_pqz_tax_payment_blocking(const PqzTaxPayment &r, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_pqz_transfer_blocking(const PqzTransfer &r, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_pqz_transfer_compact_blocking(const PqzTransfer &r, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_pqz_transfer_multi_blocking(const PqzTransferMulti &r, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_pqz_transfer_multi_compact_blocking(const PqzTransferMulti &r, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_pqz_unshield_blocking(const PqzUnshield &r, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_pqz_unshield_unwrap_blocking(const PqzUnshieldUnwrap &r, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_pqz_wrap_shield_blocking(const PqzWrapShield &r, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_zether_owner_roll_over_blocking(const ZetherOwnerRollOver &r, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_zether_owner_set_mode_blocking(const ZetherOwnerSetMode &r, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_zether_roll_over_batch_blocking(const ZetherRollOverBatch &r, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_zether_roll_over_blocking(const ZetherRollOver &r, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_zether_roll_over_signed_blocking(const ZetherOwnerRollOver &r, const OwnerRelay &relay, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_zether_set_roll_over_mode_blocking(const ZetherOwnerSetMode &r, const OwnerRelay &relay, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_zether_shield_blocking(const ZetherShield &r, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_zether_tax_payment_blocking(const ZetherTaxPayment &r, const std::string &confirm, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_zether_transfer_blocking(const ZetherTransfer &r, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_zether_transfer_compact_blocking(const ZetherTransferMulti &r, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_zether_transfer_multi_blocking(const ZetherTransferMulti &r, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_zether_unshield_blocking(const ZetherUnshield &r, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_zether_unshield_unwrap_blocking(const ZetherUnshieldUnwrap &r, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_zether_wrap_shield_blocking(const ZetherWrapShield &r, std::shared_ptr<CancelToken> cancel);
    Value request_verdict_blocking(const PqzVerdictRequest &r, std::shared_ptr<CancelToken> cancel);
    /**
     * The carrier of an issued invoice, in each form the format has for it.
     */
    InvoiceCarried tax_invoice_carrier(const std::string &chain, const IssuedInvoice &invoice);
    /**
     * The invoice a scanned text or a chat's payment request holds; it says whether a signature is there, never that it is good.
     */
    CarriedInvoice tax_invoice_read(const std::string &chain, InvoiceCarrier carrier);
    /**
     * The carrier of a payment request nobody signed.
     */
    InvoiceCarried tax_invoice_request(const std::string &chain, const TaxInvoice &invoice);
    IssuedInvoice tax_invoice_sign_blocking(const std::string &chain, InvoiceSigner signer, const TaxInvoice &invoice, std::shared_ptr<CancelToken> cancel);
    ZetherAnonAudit zether_anon_audit_scan_blocking(const ZetherAnonAuditRequest &r, std::shared_ptr<CancelToken> cancel);
    ZetherAnonCustodyAttested zether_anon_custody_attest_blocking(const ZetherAnonCustodyAttest &req, std::shared_ptr<ZetherAnonViewKey> from, std::shared_ptr<CancelToken> cancel);
    ZetherAnonCustody zether_anon_custody_check_blocking(const ZetherAnonCustodyCheck &req, std::shared_ptr<ZetherAnonViewKey> from, std::shared_ptr<CancelToken> cancel);
    ZetherAnonVersions zether_anon_dedications_confirm_blocking(const AnonReceiveRequest &req, const std::vector<AnonDedication> &entries, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> zether_anon_deposit_hidden_blocking(const ZetherAnonDepositHidden &req, std::shared_ptr<CancelToken> cancel);
    ZetherAnonGroupDeposit zether_anon_deposit_propose_blocking(const ZetherAnonDepositPublic &req, std::optional<std::string> builder, bool told, std::shared_ptr<ZetherAnonViewKey> from, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> zether_anon_deposit_public_blocking(const ZetherAnonDepositPublic &req, std::shared_ptr<CancelToken> cancel);
    ZetherAnonNote zether_anon_import_opening_blocking(const ZetherAnonScanRequest &req, const std::string &opening, std::shared_ptr<CancelToken> cancel);
    void zether_anon_load_reference_blocking(const std::string &chain, std::shared_ptr<CancelToken> cancel);
    ZetherAnonNotes zether_anon_notes_blocking(const ZetherAnonScanRequest &req, std::shared_ptr<CancelToken> cancel);
    AnonPayeeTerms zether_anon_payee_terms_blocking(const std::string &chain, const std::string &token, AnonPayee payee, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<AnonReceive> zether_anon_publish_kem_blocking(const AnonReceiveRequest &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<AnonReceive> zether_anon_publish_request_blocking(const AnonReceiveRequest &req, std::shared_ptr<CancelToken> cancel);
    std::string zether_anon_published_request_blocking(const std::string &chain, const std::string &payee, const std::string &token, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> zether_anon_ragequit_blocking(const ZetherAnonRagequit &req, std::shared_ptr<CancelToken> cancel);
    ZetherAnonRagequitHandoff zether_anon_ragequit_prove_blocking(const ZetherAnonRagequitProve &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> zether_anon_ragequit_sign_blocking(const ZetherAnonRagequitSign &req, std::shared_ptr<CancelToken> cancel);
    bool zether_anon_ready();
    std::shared_ptr<AnonReceive> zether_anon_receive_next_blocking(const AnonReceiveRequest &req, const std::string &group, std::shared_ptr<CancelToken> cancel);
    std::vector<AnonOwed> zether_anon_receive_owed_blocking(const AnonReceiveRequest &req, std::shared_ptr<CancelToken> cancel);
    std::optional<SubmitQuote> zether_anon_receive_quote_blocking(const std::shared_ptr<AnonReceive> &plan, std::shared_ptr<CancelToken> cancel);
    std::optional<AnonReceived> zether_anon_receive_resume_blocking(const AnonReceiveRequest &req, const std::string &group, std::shared_ptr<CancelToken> cancel);
    AnonReceived zether_anon_receive_submit_blocking(const std::shared_ptr<AnonReceive> &plan, std::optional<SubmitQuote> quote, const std::vector<AnonReceiveTerm> &terms, std::shared_ptr<CancelToken> cancel);
    /**
     * The size of the reference string `chain`'s pool proofs are made with, and how much of it a load has received so far.
     */
    ZetherAnonReference zether_anon_reference(const std::string &chain);
    std::vector<ZetherAnonRelayer> zether_anon_relayers_blocking(const std::string &chain, const std::string &token, std::shared_ptr<CancelToken> cancel);
    ZetherAnonNotes zether_anon_replay_blocking(const ZetherAnonScanRequest &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<AnonReceive> zether_anon_request_blocking(const AnonReceiveRequest &req, std::shared_ptr<CancelToken> cancel);
    std::string zether_anon_resend_opening_blocking(const ZetherAnonScanRequest &req, uint64_t position, std::shared_ptr<CancelToken> cancel);
    ZetherAnonNotes zether_anon_scan_blocking(const ZetherAnonScanRequest &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> zether_anon_tax_pay_blocking(const ZetherAnonTaxPay &r, const std::string &confirm, std::shared_ptr<CancelToken> cancel);
    ZetherTaxReview zether_anon_tax_review_blocking(const ZetherAnonTaxPay &r, std::optional<std::string> reported, std::shared_ptr<CancelToken> cancel);
    ZetherAnonVersions zether_anon_versions_blocking(const AnonReceiveRequest &req, std::shared_ptr<CancelToken> cancel);
    void zether_anon_view_dedications_confirm_blocking(const std::shared_ptr<ZetherAnonViewKey> &view, const std::vector<AnonDedication> &entries, std::shared_ptr<CancelToken> cancel);
    ZetherAnonNote zether_anon_view_import_opening_blocking(const std::shared_ptr<ZetherAnonViewKey> &view, const std::string &opening, std::shared_ptr<CancelToken> cancel);
    void zether_anon_view_key_check_confirm(const std::shared_ptr<ZetherAnonViewKey> &view, const std::string &check);
    std::shared_ptr<SecretBytes> zether_anon_view_key_export_blocking(const ZetherAnonViewScope &scope, std::shared_ptr<ZetherAnonViewKey> from, const std::string &check, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<ZetherAnonViewKey> zether_anon_view_key_import_blocking(const std::shared_ptr<SecretBytes> &bytes, const ZetherAnonViewScope &scope, bool told, std::shared_ptr<CancelToken> cancel);
    /**
     * The notice to show before an import of `scope`'s view key: the nodes learn which UA this device watches. Asks nothing.
     */
    std::string zether_anon_view_key_import_notice(const ZetherAnonViewScope &scope);
    ZetherAnonViewExport zether_anon_view_key_terms_blocking(const ZetherAnonViewScope &scope, std::shared_ptr<ZetherAnonViewKey> from, std::shared_ptr<CancelToken> cancel);
    ZetherAnonNotes zether_anon_view_notes_blocking(const std::shared_ptr<ZetherAnonViewKey> &view, std::shared_ptr<CancelToken> cancel);
    std::string zether_anon_view_request_blocking(const std::shared_ptr<ZetherAnonViewKey> &view, uint64_t version, std::optional<uint32_t> k, bool not_own_seed, std::shared_ptr<CancelToken> cancel);
    ZetherAnonNotes zether_anon_view_scan_blocking(const std::shared_ptr<ZetherAnonViewKey> &view, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> zether_anon_withdraw_blocking(const ZetherAnonWithdraw &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> zether_anon_withdraw_hidden_blocking(const ZetherAnonWithdrawHidden &req, std::shared_ptr<CancelToken> cancel);
    ZetherSecondReview zether_anon_withdraw_hidden_second_auditor_review_blocking(const ZetherAnonWithdrawHidden &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> zether_anon_withdraw_next_blocking(const std::string &op, std::optional<std::string> own_account, std::optional<ConfirmPayerLink> own_link, std::shared_ptr<CancelToken> cancel);
    std::vector<ZetherAnonRelayer> zether_anon_withdraw_relayers_blocking(const std::string &chain, const std::string &token, bool hidden, std::shared_ptr<CancelToken> cancel);
    ZetherAnonWithdrawState zether_anon_withdraw_state_blocking(const std::string &op, std::shared_ptr<CancelToken> cancel);
    ZetherAuditRead zether_audit_read_blocking(const ZetherAuditReadRequest &r, std::shared_ptr<CancelToken> cancel);
    ZetherBalance zether_balance_blocking(const ZetherBalanceRequest &req, std::shared_ptr<CancelToken> cancel);
    InvoiceOffer zether_invoice_offer_blocking(const std::string &chain, const std::string &buyer, const IssuedInvoice &invoice, std::shared_ptr<CancelToken> cancel);
    ZetherKeyInfo zether_key_blocking(const std::string &seed, uint32_t account, std::shared_ptr<CancelToken> cancel);
    std::vector<ZetherPaymentAuditor> zether_payment_auditors_blocking(const ZetherPaymentAuditors &r, std::shared_ptr<CancelToken> cancel);
    ZetherReceivedPage zether_received_blocking(const ZetherTaxCreditsRequest &r, std::shared_ptr<CancelToken> cancel);
    ZetherSecondAuditorChecked zether_second_auditor_check_blocking(const ZetherSecondAuditorCheckRequest &r, std::shared_ptr<CancelToken> cancel);
    ZetherSecondAuditorDisclosure zether_second_auditor_disclose_blocking(const ZetherSecondAuditorDisclosureRequest &r, std::shared_ptr<CancelToken> cancel);
    ZetherSecondAuditorList zether_second_auditor_list_blocking(const ZetherSecondAuditorListRequest &r, std::shared_ptr<CancelToken> cancel);
    ZetherSecondAuditorRead zether_second_auditor_read_blocking(const ZetherSecondAuditorReadRequest &r, std::shared_ptr<CancelToken> cancel);
    ZetherTaxCredits zether_tax_credits_blocking(const ZetherTaxCreditsRequest &r, std::shared_ptr<CancelToken> cancel);
    IssuedInvoice zether_tax_invoice_blocking(const ZetherTaxInvoiceRequest &r, std::shared_ptr<CancelToken> cancel);
    CheckedInvoice zether_tax_invoice_check_blocking(const std::string &chain, const std::string &buyer, const IssuedInvoice &i, std::shared_ptr<CancelToken> cancel);
    ZetherTaxMatch zether_tax_match_blocking(const ZetherTaxReceived &credit, const ZetherTaxMeant &meant, std::shared_ptr<CancelToken> cancel);
    ZetherTaxReview zether_tax_review_blocking(const ZetherTaxPayment &r, std::optional<std::string> reported, std::shared_ptr<CancelToken> cancel);
    ZetherTaxSent zether_tax_sent_blocking(const ZetherTaxSentRequest &r, std::shared_ptr<CancelToken> cancel);
    ZetherSecondReview zether_transfer_second_auditor_review_blocking(const ZetherTransferMulti &r, bool compact, std::shared_ptr<CancelToken> cancel);

    private:
    Confidential(const Confidential &);

    Confidential(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};


namespace uniffi {
    struct FfiConverterDex;
} // namespace uniffi

/**
 * The DEX (spec §10).
 */
struct Dex {
    friend uniffi::FfiConverterDex;

    Dex() = delete;

    Dex(Dex &&) = delete;

    Dex &operator=(const Dex &) = delete;
    Dex &operator=(Dex &&) = delete;

    ~Dex();
    std::string cancel_all_blocking(const CancelAll &req, std::shared_ptr<CancelToken> cancel);
    std::string depth_blocking(const std::string &chain, int64_t market, std::optional<uint32_t> levels, std::shared_ptr<CancelToken> cancel);
    std::string markets_blocking(const std::string &chain, std::shared_ptr<CancelToken> cancel);
    std::string member_sign_cancel_all_blocking(const CancelAll &req, std::shared_ptr<CancelToken> cancel);
    std::string member_sign_order_blocking(const std::shared_ptr<PreparedOrder> &order, std::shared_ptr<CancelToken> cancel);
    std::string orders_blocking(const std::string &chain, const std::string &maker, std::shared_ptr<CancelToken> cancel);
    std::string place_blocking(const std::shared_ptr<PreparedOrder> &order, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_cancel_order_blocking(const CancelOrder &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_cancel_wrap_order_blocking(const CancelWrapOrder &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<PreparedOrder> prepare_liquidity_order_blocking(const LiquidityOrder &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<PreparedOrder> prepare_trade_order_blocking(const TradeOrder &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_wrap_order_blocking(const WrapOrder &req, std::shared_ptr<CancelToken> cancel);
    SignedOrder sign_order_blocking(const std::shared_ptr<PreparedOrder> &order, std::shared_ptr<CancelToken> cancel);
    std::string ticker_blocking(const std::string &chain, int64_t market, std::shared_ptr<CancelToken> cancel);
    std::string trades_blocking(const std::string &chain, int64_t market, std::shared_ptr<CancelToken> cancel);

    private:
    Dex(const Dex &);

    Dex(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};


namespace uniffi {
    struct FfiConverterImportReview;
} // namespace uniffi

/**
 * An opened export (spec §10.1): the store's review (its payload in memory only, wiped at drop) with the seed and account
 * counts of its keystore. No `Debug`.
 */
struct ImportReview {
    friend uniffi::FfiConverterImportReview;

    ImportReview() = delete;

    ImportReview(ImportReview &&) = delete;

    ImportReview &operator=(const ImportReview &) = delete;
    ImportReview &operator=(ImportReview &&) = delete;

    ~ImportReview();
    /**
     * The accounts of its keystore.
     */
    uint32_t accounts();
    /**
     * Whether the exported profile was hidden.
     */
    bool hidden();
    /**
     * The export's profile name, as a plain string of the foreign language (not wiped): for a hidden profile ([`Self::hidden`])
     * that is its hidden name, which every other entry takes as a `SecretBytes` handle (wave-2 review F-7; the Rust API has
     * the same shape); a caller drops it as soon as the user has seen it.
     */
    std::string name();
    /**
     * The seeds of its keystore.
     */
    uint32_t seeds();
    /**
     * Every setting with its item id, the kept ones marked (credential references are never listed).
     */
    std::vector<ReviewItem> settings();
    /**
     * What the user is told before the import, by code.
     */
    std::vector<std::string> warnings();

    private:
    ImportReview(const ImportReview &);

    ImportReview(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};


namespace uniffi {
    struct FfiConverterOp;
} // namespace uniffi

/**
 * Operations: quote, submit, follow (spec §13).
 */
struct Op {
    friend uniffi::FfiConverterOp;

    Op() = delete;

    Op(Op &&) = delete;

    Op &operator=(const Op &) = delete;
    Op &operator=(Op &&) = delete;

    ~Op();
    BlsMultiPart bls_multi_part_blocking(const std::shared_ptr<Prepared> &prepared, KeyRef member, std::shared_ptr<CancelToken> cancel);
    /**
     * Whether `part` is a valid partial of `prepared`'s group on it (`bls12381-multi`, spec §5.4).
     */
    bool bls_multi_part_ok(const std::shared_ptr<Prepared> &prepared, const BlsMultiPart &part);
    /**
     * Member `member`'s PoP part for its group's registration.
     */
    BlsMultiPart bls_multi_pop_part(KeyRef member);
    /**
     * Whether `part` is a valid PoP part of the group `key_data` (`0x` hex).
     */
    bool bls_multi_pop_part_ok(const std::string &key_data, const BlsMultiPart &part);
    std::optional<uint64_t> deadline_blocking(const std::string &op, std::shared_ptr<CancelToken> cancel);
    void drop_unsent_blocking(const std::string &op, std::shared_ptr<CancelToken> cancel);
    /**
     * The holder's answer to a preview that is not sent, a refused `prepare` included (CLI-SDK-0040).
     */
    void end_preview();
    void follow_imported_blocking(const std::string &op, std::shared_ptr<CancelToken> cancel);
    SignedOpBlob hand_off_blocking(const std::shared_ptr<Prepared> &prepared, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> import_signed_blocking(const SignedOpBlob &blob, const ImportExpect &expect, std::shared_ptr<CancelToken> cancel);
    std::string member_sign_blocking(const std::shared_ptr<Prepared> &prepared, std::shared_ptr<CancelToken> cancel);
    SubmitQuote quote_blocking(const std::shared_ptr<Prepared> &prepared, SubmitPath path, std::shared_ptr<CancelToken> cancel);
    SubmitQuote quote_register_bls_multi_blocking(const std::string &chain, const std::string &key_data, KeyRef payer, std::shared_ptr<CancelToken> cancel);
    SubmitQuote quote_with_gas_blocking(const std::shared_ptr<Prepared> &prepared, SubmitPath path, uint64_t gas, std::shared_ptr<CancelToken> cancel);
    std::optional<SubmitQuote> raised_quote_blocking(const std::string &op, std::shared_ptr<CancelToken> cancel);
    std::optional<std::string> refusal_blocking(const std::string &op, std::shared_ptr<CancelToken> cancel);
    std::string register_bls_multi_blocking(const std::string &chain, const std::string &key_data, const std::vector<BlsMultiPart> &parts, const SubmitQuote &quote, std::shared_ptr<CancelToken> cancel);
    void resend_blocking(const std::string &op, const SubmitQuote &quote, std::shared_ptr<CancelToken> cancel);
    void resend_imported_blocking(const std::string &op, const SubmitQuote &quote, const ConfirmImportedResign &confirm, std::shared_ptr<CancelToken> cancel);
    void resend_linked_blocking(const std::string &op, const SubmitQuote &quote, const ConfirmPayerLink &link, std::optional<ConfirmImportedResign> imported, std::shared_ptr<CancelToken> cancel);
    uint32_t resume_blocking(std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> revise_blocking(const std::string &op, std::optional<std::string> change, std::optional<std::string> payout, std::optional<std::string> own_account, std::optional<ConfirmPayerLink> own_link, std::shared_ptr<CancelToken> cancel);
    OpState state_blocking(const std::string &op, std::shared_ptr<CancelToken> cancel);
    std::string submit_blocking(const std::shared_ptr<Prepared> &prepared, const SubmitQuote &quote, std::shared_ptr<CancelToken> cancel);
    std::string submit_bls_multi_blocking(const std::shared_ptr<Prepared> &prepared, const SubmitQuote &quote, const std::vector<BlsMultiPart> &parts, bool surplus, std::shared_ptr<CancelToken> cancel);
    std::string submit_bls_multi_linked_blocking(const std::shared_ptr<Prepared> &prepared, const SubmitQuote &quote, const std::vector<BlsMultiPart> &parts, bool surplus, const ConfirmPayerLink &link, std::shared_ptr<CancelToken> cancel);
    std::string submit_linked_blocking(const std::shared_ptr<Prepared> &prepared, const SubmitQuote &quote, const ConfirmPayerLink &link, std::shared_ptr<CancelToken> cancel);

    private:
    Op(const Op &);

    Op(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};


namespace uniffi {
    struct FfiConverterPqzAnonViewKey;
} // namespace uniffi

/**
 * An imported view handle (opaque, of this process).
 */
struct PqzAnonViewKey {
    friend uniffi::FfiConverterPqzAnonViewKey;

    PqzAnonViewKey() = delete;

    PqzAnonViewKey(PqzAnonViewKey &&) = delete;

    PqzAnonViewKey &operator=(const PqzAnonViewKey &) = delete;
    PqzAnonViewKey &operator=(PqzAnonViewKey &&) = delete;

    ~PqzAnonViewKey();
    PqzAnonViewScope scope();
    /**
     * What the import shows, the `check` to compare with the exporting device among it.
     */
    PqzAnonViewImport shown();

    private:
    PqzAnonViewKey(const PqzAnonViewKey &);

    PqzAnonViewKey(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};


namespace uniffi {
    struct FfiConverterPreparedOrder;
} // namespace uniffi

/**
 * An order prepared (a trade order or a liquidity order): opaque, holding nothing signed.
 */
struct PreparedOrder {
    friend uniffi::FfiConverterPreparedOrder;

    PreparedOrder() = delete;

    PreparedOrder(PreparedOrder &&) = delete;

    PreparedOrder &operator=(const PreparedOrder &) = delete;
    PreparedOrder &operator=(PreparedOrder &&) = delete;

    ~PreparedOrder();
    std::string chain();
    /**
     * The order's hash (its typed digest).
     */
    std::string id();
    std::vector<ReviewField> review();
    KeyRef signer();

    private:
    PreparedOrder(const PreparedOrder &);

    PreparedOrder(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};




/**
 * The app's keychain (spec §11; `scaas-profile`'s `ProfileKeychain`): the store's anchors, the `protected` marker and the
 * platform key's item, small items named `scaas.profile.<id>.<what>`. Synchronous in both surfaces (the store calls it on a
 * blocking thread); `remove` is the item's delete (a C++ keyword), and of an item that is not there succeeds (a protected open
 * retries a stale item's removal and says it again while it fails: review F-8). Any error, a foreign exception too, is the
 * store's `VaultIo`.
 */
struct ProfileKeychain {
    virtual ~ProfileKeychain() {}
    virtual std::optional<std::vector<uint8_t>> get(const std::string &name) = 0;
    virtual void put(const std::string &name, const std::vector<uint8_t> &bytes) = 0;
    virtual void remove(const std::string &name) = 0;
};

namespace uniffi {
    struct UniffiCallbackInterfaceProfileKeychain {
        static void uniffi_free(uint64_t uniffi_handle);
        static uint64_t uniffi_clone(uint64_t uniffi_handle);
        static void init();
        static void get(uint64_t uniffi_handle,RustBuffer name,RustBuffer & uniffi_out_return,RustCallStatus *out_status);
        static void put(uint64_t uniffi_handle,RustBuffer name,RustBuffer bytes,void * uniffi_out_return,RustCallStatus *out_status);
        static void remove(uint64_t uniffi_handle,RustBuffer name,void * uniffi_out_return,RustCallStatus *out_status);

    private:
        static inline UniffiVTableCallbackInterfaceProfileKeychain vtable = UniffiVTableCallbackInterfaceProfileKeychain {
            .uniffi_free = reinterpret_cast<void *>(&uniffi_free),
            .uniffi_clone = reinterpret_cast<void *>(&uniffi_clone),
            .get = reinterpret_cast<void *>(&get),
            .put = reinterpret_cast<void *>(&put),
            .remove = reinterpret_cast<void *>(&remove),
        };
    };
}

namespace uniffi {
    struct FfiConverterProfileKeychain;
} // namespace uniffi

/**
 * The app's keychain (spec §11; `scaas-profile`'s `ProfileKeychain`): the store's anchors, the `protected` marker and the
 * platform key's item, small items named `scaas.profile.<id>.<what>`. Synchronous in both surfaces (the store calls it on a
 * blocking thread); `remove` is the item's delete (a C++ keyword), and of an item that is not there succeeds (a protected open
 * retries a stale item's removal and says it again while it fails: review F-8). Any error, a foreign exception too, is the
 * store's `VaultIo`.
 */
struct ProfileKeychainImpl : public ProfileKeychain {
    friend uniffi::FfiConverterProfileKeychain;

    ProfileKeychainImpl() = delete;

    ProfileKeychainImpl(ProfileKeychainImpl &&) = delete;

    ProfileKeychainImpl &operator=(const ProfileKeychainImpl &) = delete;
    ProfileKeychainImpl &operator=(ProfileKeychainImpl &&) = delete;

    ~ProfileKeychainImpl();
    std::optional<std::vector<uint8_t>> get(const std::string &name);
    void put(const std::string &name, const std::vector<uint8_t> &bytes);
    void remove(const std::string &name);

    private:
    ProfileKeychainImpl(const ProfileKeychainImpl &);

    ProfileKeychainImpl(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};


namespace uniffi {
    struct FfiConverterSdk;
} // namespace uniffi

/**
 * The SDK (spec §4): the module accessors, events, watching.
 */
struct Sdk {
    friend uniffi::FfiConverterSdk;

    Sdk() = delete;

    Sdk(Sdk &&) = delete;

    Sdk &operator=(const Sdk &) = delete;
    Sdk &operator=(Sdk &&) = delete;

    ~Sdk();
    /**
     * The account module (spec §7).
     */
    std::shared_ptr<Account> account();
    /**
     * The admin module (spec §11).
     */
    std::shared_ptr<Admin> admin();
    /**
     * The confidential module (spec §9).
     */
    std::shared_ptr<Confidential> confidential();
    /**
     * The DEX module (spec §10).
     */
    std::shared_ptr<Dex> dex();
    /**
     * The limits in force.
     */
    Limits limits();
    /**
     * The operations module (spec §13).
     */
    std::shared_ptr<Op> op();
    uint64_t state_rev_blocking(std::shared_ptr<CancelToken> cancel);
    /**
     * A subscription to the SDK's events (spec §14).
     */
    std::shared_ptr<Subscription> subscribe();
    /**
     * The seed module (spec §6).
     */
    std::shared_ptr<Vault> vault();
    /**
     * The wallet module (spec §8).
     */
    std::shared_ptr<Wallet> wallet();
    void watch_blocking(const std::string &account, const std::vector<std::string> &chains, std::shared_ptr<CancelToken> cancel);

    private:
    Sdk(const Sdk &);

    Sdk(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};


namespace uniffi {
    struct FfiConverterSubscription;
} // namespace uniffi

/**
 * A subscription to the SDK's events (spec §14): a bounded queue, `Lagged { missed }` for a slow reader.
 */
struct Subscription {
    friend uniffi::FfiConverterSubscription;

    Subscription() = delete;

    Subscription(Subscription &&) = delete;

    Subscription &operator=(const Subscription &) = delete;
    Subscription &operator=(Subscription &&) = delete;

    ~Subscription();
    /**
     * The next event, or `None` within `timeout_ms` (blocks the calling thread; never a UI thread).
     */
    std::optional<Event> next_blocking(uint64_t timeout_ms);

    private:
    Subscription(const Subscription &);

    Subscription(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};




/**
 * The app's authenticator (spec §6.10) as a sync foreign interface, called on a blocking thread; secret outputs through the
 * copy calls into the secret whose id it is given.
 */
struct SyncAuthenticator {
    virtual ~SyncAuthenticator() {}
    virtual PasskeyCreated create_passkey(const std::string &rp_id, const std::string &user_name, const std::vector<std::vector<uint8_t>> &exclude) = 0;
    virtual Assertion get_assertion(const AssertionRequest &req, uint64_t prf_out) = 0;
    /**
     * `key_handle`: the platform key's handle (named as in the async `ForeignAuthenticator`)
     */
    virtual void platform_secret(const std::string &key_handle, const std::vector<uint8_t> &salt, const std::string &reason, std::optional<KeyPolicy> policy, uint64_t out) = 0;
    virtual SePublic p256_generate(const KeyPolicy &policy) = 0;
    virtual std::vector<uint8_t> p256_sign(const std::string &key_handle, const std::vector<uint8_t> &ua_msg, const std::string &reason) = 0;
};

namespace uniffi {
    struct UniffiCallbackInterfaceSyncAuthenticator {
        static void uniffi_free(uint64_t uniffi_handle);
        static uint64_t uniffi_clone(uint64_t uniffi_handle);
        static void init();
        static void create_passkey(uint64_t uniffi_handle,RustBuffer rp_id,RustBuffer user_name,RustBuffer exclude,RustBuffer & uniffi_out_return,RustCallStatus *out_status);
        static void get_assertion(uint64_t uniffi_handle,RustBuffer req,uint64_t prf_out,RustBuffer & uniffi_out_return,RustCallStatus *out_status);
        static void platform_secret(uint64_t uniffi_handle,RustBuffer key_handle,RustBuffer salt,RustBuffer reason,RustBuffer policy,uint64_t out,void * uniffi_out_return,RustCallStatus *out_status);
        static void p256_generate(uint64_t uniffi_handle,RustBuffer policy,RustBuffer & uniffi_out_return,RustCallStatus *out_status);
        static void p256_sign(uint64_t uniffi_handle,RustBuffer key_handle,RustBuffer ua_msg,RustBuffer reason,RustBuffer & uniffi_out_return,RustCallStatus *out_status);

    private:
        static inline UniffiVTableCallbackInterfaceSyncAuthenticator vtable = UniffiVTableCallbackInterfaceSyncAuthenticator {
            .uniffi_free = reinterpret_cast<void *>(&uniffi_free),
            .uniffi_clone = reinterpret_cast<void *>(&uniffi_clone),
            .create_passkey = reinterpret_cast<void *>(&create_passkey),
            .get_assertion = reinterpret_cast<void *>(&get_assertion),
            .platform_secret = reinterpret_cast<void *>(&platform_secret),
            .p256_generate = reinterpret_cast<void *>(&p256_generate),
            .p256_sign = reinterpret_cast<void *>(&p256_sign),
        };
    };
}

namespace uniffi {
    struct FfiConverterSyncAuthenticator;
} // namespace uniffi

/**
 * The app's authenticator (spec §6.10) as a sync foreign interface, called on a blocking thread; secret outputs through the
 * copy calls into the secret whose id it is given.
 */
struct SyncAuthenticatorImpl : public SyncAuthenticator {
    friend uniffi::FfiConverterSyncAuthenticator;

    SyncAuthenticatorImpl() = delete;

    SyncAuthenticatorImpl(SyncAuthenticatorImpl &&) = delete;

    SyncAuthenticatorImpl &operator=(const SyncAuthenticatorImpl &) = delete;
    SyncAuthenticatorImpl &operator=(SyncAuthenticatorImpl &&) = delete;

    ~SyncAuthenticatorImpl();
    PasskeyCreated create_passkey(const std::string &rp_id, const std::string &user_name, const std::vector<std::vector<uint8_t>> &exclude);
    Assertion get_assertion(const AssertionRequest &req, uint64_t prf_out);
    /**
     * `key_handle`: the platform key's handle (named as in the async `ForeignAuthenticator`)
     */
    void platform_secret(const std::string &key_handle, const std::vector<uint8_t> &salt, const std::string &reason, std::optional<KeyPolicy> policy, uint64_t out);
    SePublic p256_generate(const KeyPolicy &policy);
    std::vector<uint8_t> p256_sign(const std::string &key_handle, const std::vector<uint8_t> &ua_msg, const std::string &reason);

    private:
    SyncAuthenticatorImpl(const SyncAuthenticatorImpl &);

    SyncAuthenticatorImpl(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};




/**
 * The app's store (spec §6.9) as a sync foreign interface, called by the SDK on a blocking thread. `remove` is the store's
 * `delete` (a C++ keyword).
 */
struct SyncStore {
    virtual ~SyncStore() {}
    virtual std::optional<StoredItem> get(const std::string &name, const std::string &reason) = 0;
    virtual void put_if(const std::string &name, std::optional<uint64_t> prev_rev, const std::vector<uint8_t> &bytes, const StorePolicy &policy) = 0;
    virtual void remove(const std::string &name) = 0;
    virtual uint64_t lock(const std::string &name) = 0;
    virtual void unlock(uint64_t token) = 0;
};

namespace uniffi {
    struct UniffiCallbackInterfaceSyncStore {
        static void uniffi_free(uint64_t uniffi_handle);
        static uint64_t uniffi_clone(uint64_t uniffi_handle);
        static void init();
        static void get(uint64_t uniffi_handle,RustBuffer name,RustBuffer reason,RustBuffer & uniffi_out_return,RustCallStatus *out_status);
        static void put_if(uint64_t uniffi_handle,RustBuffer name,RustBuffer prev_rev,RustBuffer bytes,RustBuffer policy,void * uniffi_out_return,RustCallStatus *out_status);
        static void remove(uint64_t uniffi_handle,RustBuffer name,void * uniffi_out_return,RustCallStatus *out_status);
        static void lock(uint64_t uniffi_handle,RustBuffer name,uint64_t & uniffi_out_return,RustCallStatus *out_status);
        static void unlock(uint64_t uniffi_handle,uint64_t token,void * uniffi_out_return,RustCallStatus *out_status);

    private:
        static inline UniffiVTableCallbackInterfaceSyncStore vtable = UniffiVTableCallbackInterfaceSyncStore {
            .uniffi_free = reinterpret_cast<void *>(&uniffi_free),
            .uniffi_clone = reinterpret_cast<void *>(&uniffi_clone),
            .get = reinterpret_cast<void *>(&get),
            .put_if = reinterpret_cast<void *>(&put_if),
            .remove = reinterpret_cast<void *>(&remove),
            .lock = reinterpret_cast<void *>(&lock),
            .unlock = reinterpret_cast<void *>(&unlock),
        };
    };
}

namespace uniffi {
    struct FfiConverterSyncStore;
} // namespace uniffi

/**
 * The app's store (spec §6.9) as a sync foreign interface, called by the SDK on a blocking thread. `remove` is the store's
 * `delete` (a C++ keyword).
 */
struct SyncStoreImpl : public SyncStore {
    friend uniffi::FfiConverterSyncStore;

    SyncStoreImpl() = delete;

    SyncStoreImpl(SyncStoreImpl &&) = delete;

    SyncStoreImpl &operator=(const SyncStoreImpl &) = delete;
    SyncStoreImpl &operator=(SyncStoreImpl &&) = delete;

    ~SyncStoreImpl();
    std::optional<StoredItem> get(const std::string &name, const std::string &reason);
    void put_if(const std::string &name, std::optional<uint64_t> prev_rev, const std::vector<uint8_t> &bytes, const StorePolicy &policy);
    void remove(const std::string &name);
    uint64_t lock(const std::string &name);
    void unlock(uint64_t token);

    private:
    SyncStoreImpl(const SyncStoreImpl &);

    SyncStoreImpl(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};


namespace uniffi {
    struct FfiConverterUnsignedRegistration;
} // namespace uniffi

/**
 * A registration built and not signed (ZAP-0077): opaque, in memory only; dropped by its caller, it is gone.
 */
struct UnsignedRegistration {
    friend uniffi::FfiConverterUnsignedRegistration;

    UnsignedRegistration() = delete;

    UnsignedRegistration(UnsignedRegistration &&) = delete;

    UnsignedRegistration &operator=(const UnsignedRegistration &) = delete;
    UnsignedRegistration &operator=(UnsignedRegistration &&) = delete;

    ~UnsignedRegistration();
    std::string chain();
    /**
     * The payment KEM families (1, 2) asked for that the registry does not list.
     */
    std::vector<uint8_t> families_left_out();
    std::string ua();
    std::vector<UnsignedWrite> writes();

    private:
    UnsignedRegistration(const UnsignedRegistration &);

    UnsignedRegistration(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};


namespace uniffi {
    struct FfiConverterUserProfile;
} // namespace uniffi

/**
 * An open profile (spec §11): its `Sdk`, its settings, its lock. Call `lock` when done with it: a profile object a
 * garbage-collected language drops without it keeps the instance lock until its last handle is collected, so a re-open
 * is `ProfileInUse` meanwhile (wave-2 review D-4). `sdk`: a second call returns the same `Sdk`, opened with the first
 * call's config; a later call's config, its limits too, is not read (lock and open the profile again to change them;
 * review B-7). A `*_blocking` call cancelled by its token returns `Cancelled` while its work goes on: one that commits (a
 * passphrase set or changed, a hide, a show, a rename, a delete, settings written) may have completed; `list`, or an
 * `open` with each passphrase, tells which (review D-4).
 */
struct UserProfile {
    friend uniffi::FfiConverterUserProfile;

    UserProfile() = delete;

    UserProfile(UserProfile &&) = delete;

    UserProfile &operator=(const UserProfile &) = delete;
    UserProfile &operator=(UserProfile &&) = delete;

    ~UserProfile();
    void accept_rollback_blocking(const ProfilePart &part, const std::string &name, std::shared_ptr<CancelToken> cancel);
    void change_passphrase_blocking(const std::shared_ptr<SecretBytes> &old, const std::shared_ptr<SecretBytes> &new_, std::optional<KdfParams> kdf, std::shared_ptr<CancelToken> cancel);
    void delete_blocking(const ConfirmDeleteProfile &confirm, std::optional<ConfirmDeleteUnbacked> unbacked, std::shared_ptr<CancelToken> cancel);
    DeletePreview delete_preview_blocking(std::shared_ptr<CancelToken> cancel);
    void disable_platform_unlock_blocking(std::shared_ptr<CancelToken> cancel);
    void enable_platform_unlock_blocking(const std::shared_ptr<SecretBytes> &passphrase, const KeyPolicy &policy, std::shared_ptr<CancelToken> cancel);
    void export_blocking(const ConfirmExportProfile &confirm, const std::shared_ptr<SecretBytes> &profile_passphrase, const std::shared_ptr<SecretBytes> &export_passphrase, std::optional<KdfParams> kdf, ExportTarget target, std::shared_ptr<CancelToken> cancel);
    void hide_blocking(const std::shared_ptr<SecretBytes> &passphrase, std::shared_ptr<CancelToken> cancel);
    std::vector<std::string> lock_blocking(std::shared_ptr<CancelToken> cancel);
    std::optional<MigratedSeeds> migrated_seeds_blocking(std::shared_ptr<CancelToken> cancel);
    void rename_blocking(const std::shared_ptr<SecretBytes> &name, std::shared_ptr<SecretBytes> passphrase, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Sdk> sdk_blocking(const ProfileSdkConfig &config, std::shared_ptr<CancelToken> cancel);
    void set_passphrase_blocking(const std::shared_ptr<SecretBytes> &passphrase, std::optional<KdfParams> kdf, std::optional<std::vector<uint8_t>> keep_settings, std::optional<ConfirmMigratedSeeds> migrated, std::shared_ptr<CancelToken> cancel);
    void set_settings_blocking(const ProfileSettings &settings, std::shared_ptr<SecretBytes> passphrase, std::shared_ptr<CancelToken> cancel);
    ProfileSettings settings_blocking(std::shared_ptr<CancelToken> cancel);
    void show_blocking(std::shared_ptr<CancelToken> cancel);

    private:
    UserProfile(const UserProfile &);

    UserProfile(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};


namespace uniffi {
    struct FfiConverterUserProfiles;
} // namespace uniffi

/**
 * The profiles of one root (spec §10, §11). A `*_blocking` call cancelled by its token returns `Cancelled` while its
 * work goes on: one that commits (a delete, an import) may have completed; `list` tells which (wave-2 review D-4).
 */
struct UserProfiles {
    friend uniffi::FfiConverterUserProfiles;

    UserProfiles() = delete;

    UserProfiles(UserProfiles &&) = delete;

    UserProfiles &operator=(const UserProfiles &) = delete;
    UserProfiles &operator=(UserProfiles &&) = delete;

    ~UserProfiles();
    UserProfileInfo create_blocking(const std::string &name, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<UserProfile> create_hidden_blocking(const std::shared_ptr<SecretBytes> &name, const std::shared_ptr<SecretBytes> &passphrase, std::optional<KdfParams> kdf, std::shared_ptr<CancelToken> cancel);
    void delete_locked_blocking(const std::string &id, const ConfirmDeleteProfile &confirm, const ConfirmDeleteUnreadable &unreadable, std::shared_ptr<CancelToken> cancel);
    /**
     * The events since the last call (no id, no name): `ProfileIndexMismatch`, `ProfileRollback`, `ProfileDamaged`,
     * `ProfileKeychainStale` (review E-8: a list call, not a subscription).
     */
    std::vector<Event> events();
    std::vector<HiddenMatch> hidden_matches_blocking(const std::shared_ptr<SecretBytes> &name, const std::shared_ptr<SecretBytes> &passphrase, std::shared_ptr<CancelToken> cancel);
    UserProfileInfo import_blocking(const std::shared_ptr<ImportReview> &review, const ImportChoices &choices, const std::shared_ptr<SecretBytes> &profile_passphrase, std::optional<std::string> name, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<ImportReview> import_preview_blocking(ImportSource source, const std::shared_ptr<SecretBytes> &export_passphrase, std::shared_ptr<CancelToken> cancel);
    std::vector<UserProfileInfo> list_blocking(std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<UserProfile> open_blocking(const std::string &id, std::optional<ProfileUnlock> unlock, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<UserProfile> open_hidden_blocking(const std::shared_ptr<SecretBytes> &name, const std::shared_ptr<SecretBytes> &passphrase, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<UserProfile> open_hidden_match_blocking(const std::shared_ptr<SecretBytes> &name, const std::shared_ptr<SecretBytes> &passphrase, const HiddenMatch &choice, std::shared_ptr<CancelToken> cancel);
    void purge_tombstones_blocking(const ConfirmPurgeTombstones &confirm, std::shared_ptr<CancelToken> cancel);
    void rebuild_index_blocking(const ConfirmRebuildIndex &confirm, std::shared_ptr<CancelToken> cancel);

    private:
    UserProfiles(const UserProfiles &);

    UserProfiles(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};


namespace uniffi {
    struct FfiConverterVault;
} // namespace uniffi

/**
 * Seeds (spec §6).
 */
struct Vault {
    friend uniffi::FfiConverterVault;

    Vault() = delete;

    Vault(Vault &&) = delete;

    Vault &operator=(const Vault &) = delete;
    Vault &operator=(Vault &&) = delete;

    ~Vault();
    void accept_rollback_blocking(std::shared_ptr<CancelToken> cancel);
    void change_passphrase_blocking(const std::string &seed, const std::shared_ptr<SecretBytes> &old, const std::shared_ptr<SecretBytes> &new_, std::shared_ptr<CancelToken> cancel);
    void confirm_backup_blocking(const std::string &seed, std::shared_ptr<CancelToken> cancel);
    NewSeed derive_child_blocking(const DeriveChild &req, std::shared_ptr<CancelToken> cancel);
    NewSeed derive_from_key_blocking(const DeriveFromKey &req, std::shared_ptr<CancelToken> cancel);
    NewSeed derive_from_signature_blocking(const DeriveFromSignature &req, std::shared_ptr<CancelToken> cancel);
    void disable_prf_unlock_blocking(const std::string &seed, std::shared_ptr<CancelToken> cancel);
    void enable_passkey_unlock_blocking(const std::string &seed, const std::shared_ptr<SecretBytes> &vault_passphrase, std::shared_ptr<CancelToken> cancel);
    void enable_platform_unlock_blocking(const std::string &seed, const std::shared_ptr<SecretBytes> &vault_passphrase, const KeyPolicy &policy, std::shared_ptr<CancelToken> cancel);
    NewSeed generate_blocking(const Generate &req, std::shared_ptr<CancelToken> cancel);
    ImportedKey import_key_blocking(const ImportKey &req, std::shared_ptr<CancelToken> cancel);
    SeedInfo import_words_blocking(const ImportWords &req, std::shared_ptr<CancelToken> cancel);
    /**
     * Root (c)'s typed data for the account `account_hex` and set `set` (spec §6.6).
     */
    std::string key_derivation_typed_data(const std::string &account_hex, uint32_t set);
    bool keystore_rollback_blocking(std::shared_ptr<CancelToken> cancel);
    /**
     * Locks every seed (blocking twin of `lock_all`).
     */
    std::vector<std::string> lock_all_blocking();
    /**
     * Locks `seed` (blocking twin of `lock`; a failed call, such as one from a runtime thread, is `Internal`).
     */
    std::vector<std::string> lock_blocking(const std::string &seed);
    void lock_key_blocking(const std::string &seed, const ImportedKey &key, std::shared_ptr<CancelToken> cancel);
    void lock_key_separately_blocking(const std::string &seed, const ImportedKey &key, const std::shared_ptr<SecretBytes> &key_passphrase, std::shared_ptr<CancelToken> cancel);
    /**
     * The memory protection of an unlocked seed's arena.
     */
    MemoryProtection memory_protection(const std::string &seed);
    SessionSet open_hidden_blocking(const std::string &seed, Unlock unlock, const std::shared_ptr<SecretBytes> &bip39_passphrase, std::shared_ptr<CancelToken> cancel);
    void remove_blocking(const Remove &req, std::shared_ptr<CancelToken> cancel);
    void rename_blocking(const std::string &seed, const std::string &label, std::shared_ptr<CancelToken> cancel);
    SeedInfo seed_blocking(const std::string &seed, std::shared_ptr<CancelToken> cancel);
    std::vector<SeedInfo> seeds_blocking(std::shared_ptr<CancelToken> cancel);
    /**
     * A 65-byte signature from its compact form (a secret in, a secret out).
     */
    std::shared_ptr<SecretBytes> signature_from_compact(const std::shared_ptr<SecretBytes> &sig);
    void unlock_blocking(const std::string &seed, Unlock unlock, std::shared_ptr<CancelToken> cancel);
    void unlock_key_blocking(const std::string &seed, const ImportedKey &key, Unlock unlock, std::shared_ptr<CancelToken> cancel);
    /**
     * Whether a word (a secret) is on the BIP-39 list.
     */
    bool word_in_list(const std::shared_ptr<SecretBytes> &word);

    private:
    Vault(const Vault &);

    Vault(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};


namespace uniffi {
    struct FfiConverterWallet;
} // namespace uniffi

/**
 * Tokens, balances, payments (spec §8).
 */
struct Wallet {
    friend uniffi::FfiConverterWallet;

    Wallet() = delete;

    Wallet(Wallet &&) = delete;

    Wallet &operator=(const Wallet &) = delete;
    Wallet &operator=(Wallet &&) = delete;

    ~Wallet();
    Balances balances_blocking(const std::string &id, const std::string &chain, std::shared_ptr<CancelToken> cancel);
    PublicWrapsCreated create_public_wraps_blocking(const CreatePublicWraps &req, std::shared_ptr<CancelToken> cancel);
    HistoryPage history_blocking(const std::string &account, const std::string &chain, std::optional<Cursor> before, uint32_t limit, std::shared_ptr<CancelToken> cancel);
    NativeAddress native_address_blocking(const NativeKeyRef &key, std::optional<uint16_t> ss58_prefix, std::shared_ptr<CancelToken> cancel);
    std::optional<bool> pool_on_blocking(const std::string &chain, const std::string &token, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_add_reserve_blocking(const AddReserve &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_burn_blocking(const Burn &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_cancel_nonce_blocking(const CancelNonce &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_delegate_revoke_blocking(const DelegateRevoke &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_execute_blocking(const Execute &req, std::shared_ptr<CancelToken> cancel);
    NativeQuote prepare_native_send_blocking(const NativeSend &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_pay_blocking(const Pay &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_pay_under_mandate_blocking(const PayUnderMandate &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_pay_with_tax_blocking(const PayWithTax &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_payee_fee_blocking(const PayeeFee &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_relay_fee_blocking(const RelayFee &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_revoke_mandate_blocking(const RevokeMandate &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_set_mandate_blocking(const SetMandate &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_set_payee_blocking(const SetPayee &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_transfer_blocking(const Transfer &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_unwrap_blocking(const Unwrap &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_unwrap_leg_blocking(const UnwrapLeg &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_unwrap_to_ua_blocking(const UnwrapToUa &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_wrap_blocking(const Wrap &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_wrap_leg_blocking(const WrapLeg &req, std::shared_ptr<CancelToken> cancel);
    std::shared_ptr<Prepared> prepare_wrap_to_ua_blocking(const WrapToUa &req, std::shared_ptr<CancelToken> cancel);
    PublicWraps public_wraps_blocking(const std::string &chain, const std::string &underlying, std::shared_ptr<CancelToken> cancel);
    std::string submit_native_send_blocking(const NativeQuote &q, std::shared_ptr<CancelToken> cancel);
    std::vector<TokenInfo> tokens_blocking(const std::string &chain, bool with_index, std::shared_ptr<CancelToken> cancel);

    private:
    Wallet(const Wallet &);

    Wallet(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};


namespace uniffi {
    struct FfiConverterZetherAnonViewKey;
} // namespace uniffi

/**
 * An imported view handle (opaque, of this process).
 */
struct ZetherAnonViewKey {
    friend uniffi::FfiConverterZetherAnonViewKey;

    ZetherAnonViewKey() = delete;

    ZetherAnonViewKey(ZetherAnonViewKey &&) = delete;

    ZetherAnonViewKey &operator=(const ZetherAnonViewKey &) = delete;
    ZetherAnonViewKey &operator=(ZetherAnonViewKey &&) = delete;

    ~ZetherAnonViewKey();
    ZetherAnonViewScope scope();
    /**
     * What the import shows, the `check` to compare with the exporting device among it.
     */
    ZetherAnonViewImport shown();

    private:
    ZetherAnonViewKey(const ZetherAnonViewKey &);

    ZetherAnonViewKey(uint64_t);

    uint64_t _uniffi_internal_clone_handle() const;

    uint64_t instance = 0;
};


/**
 * One account row as the app shows it.
 */
struct AccountInfo {
    std::string id;
    /**
     * The seed the row belongs to (R2).
     */
    std::string seed;
    std::string name;
    /**
     * `ua`, `native`, `key` or `watch`.
     */
    std::string shape;
    std::optional<uint16_t> kind;
    std::optional<uint32_t> account;
    std::optional<uint32_t> index;
    std::optional<std::string> network;
    /**
     * A UA row's or a key row's UA, a native row's address, a watch row's id.
     */
    std::string id_text;
    /**
     * The seed is unlocked and its index MAC verified at unlock (spec §6.2); a locked seed's rows are unverified.
     */
    bool verified;
    /**
     * An EVM row whose code is an EIP-7702 designator (`0xef0100…`), from [`Account::marks`]; the SDK builds no type-4
     * transaction, so it cannot offer to clear it (CLI-SDK-0031).
     */
    bool delegated;
};


/**
 * `add_native`: the native key of `network` (a `scaas-ua` network name) at `index`.
 */
struct AddNative {
    std::string seed;
    std::string network;
    uint32_t index;
    std::string name;
};


/**
 * `add_ua`: the UA key `kind` of wallet `account` at `index`.
 */
struct AddUa {
    std::string seed;
    uint16_t kind;
    uint32_t account;
    uint32_t index;
    std::string name;
};


/**
 * `add_watch`: an id to watch (a `0x` 32-byte UA or a `0x` 20-byte address); no key.
 */
struct AddWatch {
    std::string seed;
    std::string watch;
    std::string name;
};


/**
 * What a submit did.
 */
struct AnonReceived {
    /**
     * the operation of the registry write sent
     */
    std::optional<std::string> op;
    /**
     * the payment request issued (ZAP-0055's or PQP-0092's named fields as JSON text), for the payer over any channel
     */
    std::optional<std::string> request;
    /**
     * the group id its later steps are owed under; none: nothing is left
     */
    std::optional<std::string> owed;
};


/**
 * A WebAuthn assertion as the platform returns it; `prf` says whether a PRF output was written.
 */
struct Assertion {
    std::vector<uint8_t> credential_id;
    std::vector<uint8_t> authenticator_data;
    std::vector<uint8_t> client_data_json;
    std::vector<uint8_t> signature;
    bool prf;
};


/**
 * A WebAuthn get-assertion request: the RP ID (the deployment's), a 32-byte challenge, the allowed credentials, the PRF salt.
 */
struct AssertionRequest {
    std::string rp_id;
    std::vector<uint8_t> challenge;
    std::vector<std::vector<uint8_t>> allow;
    std::optional<std::vector<uint8_t>> prf_salt;
};


/**
 * A member's part (spec §5.4, §4): its index in the group's key data and its partial `σ_i` (or PoP part `π_i`), 128 bytes,
 * `0x` hex.
 */
struct BlsMultiPart {
    uint8_t index;
    std::string signature;
};


/**
 * [`Op::resend_imported`]'s confirm (review B-2): the contract a followed imported operation's self-relay calls, with the
 * calldata of the import (its origin "imported"), shown to the user.
 */
struct ConfirmImportedResign {
    std::string contract;
};


/**
 * `set_passphrase`'s confirm of a migrated "default"'s seeds: the count the user was shown ([`UserProfile::migrated_seeds`]).
 */
struct ConfirmMigratedSeeds {
    uint32_t seeds;
};


/**
 * A creation's CREATE3 addresses (`scaas-ua` `create3_address`): the salt `s`, the proxy, the instance.
 */
struct Create3Preview {
    std::string s;
    std::string proxy;
    std::string instance;
};


/**
 * `create_passkey_key`: a new passkey of the deployment's RP ID (`SdkConfig::rp_id`), named `name` beside seed `seed`.
 */
struct CreatePasskeyKey {
    std::string seed;
    std::string name;
};


/**
 * What a delete loses (spec §10): the seeds of the profile's keystore and how many have no backup (`backup: pending`).
 */
struct DeletePreview {
    uint32_t seeds;
    uint32_t unbacked;
};


struct HiddenMatch {
    uint32_t index;
    uint64_t created_ms;
};


/**
 * An imported key's place: its network and its number `n` (the vault `native-import:<network>:<n>`).
 */
struct ImportedKey {
    std::string network;
    uint32_t index;
};


/**
 * An issued invoice's carrier, in each form the format has for it.
 */
struct InvoiceCarried {
    /**
     * each part's canonical bytes, `0x` hex, in file order: a chat's payment request, or one QR symbol each
     */
    std::vector<std::string> parts;
    /**
     * the parts as a `.scaasqr` text, a line each
     */
    std::string text;
    /**
     * the readable URI; `None`: the format has none for this invoice
     */
    std::optional<std::string> readable;
};


/**
 * The payment an invoice and a choice name, in shielded units.
 */
struct InvoicePayment {
    std::string payee;
    uint64_t net;
    /**
     * `None`: an untaxed payment was chosen
     */
    std::optional<uint8_t> class_;
    uint64_t tax;
    /**
     * the reference's commitment, `None` for an invoice without one and for an untaxed payment
     */
    std::optional<std::string> pay_id;
    bool signed_;
};


/**
 * An underlying's leg of a wrapped token (`legOf(underlying)`).
 */
struct LegRecord {
    /**
     * decimal
     */
    std::string num;
    std::string den;
    std::string reserve;
    uint8_t decimals;
    /**
     * false for good once a guardian disabled it
     */
    bool wrap_enabled;
    /**
     * the reason it was disabled with; `None`: none given, or not disabled
     */
    std::optional<std::string> disable_reason;
};


/**
 * A seed's memory protection (`scaas-ua`'s, its counts as `u64`).
 */
struct MemoryProtection {
    /**
     * the arena's chunks (16 KiB each)
     */
    uint64_t chunks;
    /**
     * chunks locked in RAM (`mlock`)
     */
    uint64_t locked;
    /**
     * chunks excluded from core dumps
     */
    uint64_t no_dump;
};


/**
 * The seeds a migrated "default" moves into the profile at `set_passphrase` (owner 2026-11-28, review G-3), from the keystore's
 * public fields: their count and labels, shown to the user before sealing.
 */
struct MigratedSeeds {
    uint32_t seeds;
    std::vector<std::string> labels;
};


/**
 * A native key's public parts.
 */
struct NativeAddress {
    std::string network;
    /**
     * hex, no `0x`
     */
    std::string public_key;
    /**
     * as the network prints it; `None` for `ton` and `hedera_ed25519`
     */
    std::optional<std::string> address;
    /**
     * a Polkadot key's SS58 address at the prefix asked
     */
    std::optional<std::string> ss58;
    /**
     * a Bitcoin key's witness program: its version and program (hex, no `0x`)
     */
    std::optional<uint8_t> witness_version;
    std::optional<std::string> witness_program;
};


/**
 * A seed's native key by its derivation: `network` a `scaas-ua` name; Bitcoin's `change` chain (0 receive, 1 change); a
 * `coin_type` in place of the network's (Bitcoin 0 / 1, Stellar's Pi Network); Polkadot's junction `path` (`//hard/soft`).
 *
 * Without the feature `raw-native` the raw entry does not exist (spec §8.6: no build without it can reach it):
 * ```compile_fail
 * let _ = scaas_sdk::wallet::AllowRawNative::new();
 * ```
 */
struct NativeKeyRef {
    std::string seed;
    std::string network;
    uint32_t index;
    std::optional<uint32_t> change;
    std::optional<uint32_t> coin_type;
    std::optional<std::string> path;
};


/**
 * A recorded order as the token keeps it (`order(recordId)`): what it named and what was done under it.
 */
struct OrderRecord {
    std::string subject;
    std::string beneficiary;
    uint64_t freeze_until;
    bool revoked;
    std::string max_amount;
    std::string executed;
    std::string order_id;
    /**
     * the hash of the order's document; `None`: none was given
     */
    std::optional<std::string> document_hash;
    /**
     * the reference of its revocation; `None`: not revoked
     */
    std::optional<std::string> reason_ref;
};


/**
 * A new passkey: its credential id and its key data (`webauthn-p256` 0x0100).
 */
struct PasskeyCreated {
    std::vector<uint8_t> credential_id;
    std::vector<uint8_t> key_data;
};


/**
 * The payees of a payment with both auditors and how many the token takes in one (`secondAuditorBothMaxPayees()`).
 */
struct PayeesOverCap {
    uint64_t payees;
    uint64_t cap;
};


/**
 * What [`Confidential::pqz_anon_availability`] says of a token's hidden deposits, for the pool's view and the deposit's screen.
 */
struct PqzAnonAvailability {
    bool available;
    /**
     * the continuation that does not fit
     */
    std::optional<std::string> entry;
    /**
     * where a verdict is what does not fit: the most signers of the verifier's dearest kind that do; 0: none
     */
    std::optional<uint16_t> quorum;
    /**
     * no signer list the token accepts is reached from this configuration
     */
    bool unreached;
};


/**
 * The five fields the submitter attaches to its job, with the job's name.
 */
struct PqzAnonRequestAuth {
    std::string verifier;
    uint32_t pqz_verifier_epoch;
    uint64_t verdict_valid_until;
    uint64_t expires_at;
    /**
     * a `UASig` as JSON
     */
    std::string request_sig;
    std::string origin;
};


/**
 * What the signer of a handed request is shown before it signs (PQP-0172): all of it is this SDK's own reading of the checked handoff and
 * of the chain, none of it a word of whoever handed it. The signing call takes it back as it was shown.
 */
struct PqzAnonRequestReview {
    /**
     * every field of the request that would be signed, as JSON by its name: the class, the entry with its arguments and its last block, the
     * chain and the token, the UA that signs (`subject`), the verifier and its epoch, the times, the request's id and the hashes of its
     * statement and proof, a payout's relayer and recipient, and whether it links the recipient to the payout
     */
    std::string terms;
    /**
     * what the verifier asked learns from the request, and who sends it there
     */
    std::string learns;
    /**
     * the times this wallet set at its own head
     */
    uint64_t expires_at;
    uint64_t verdict_valid_until;
    /**
     * the handoff it was read from, whole
     */
    std::string handoff_hash;
};


/**
 * What the user is shown of an export before its bytes are given out (PQP-0114's view-key row).
 */
struct PqzAnonViewExport {
    /**
     * all 32 bytes, which the importing device shows too
     */
    std::string check;
    /**
     * `scaas-ua`'s terms as JSON text, fields alone: the tier, the scope, the version and the dedications. The client puts the rest
     * of PQP-0114's view-key row in words: what a key of this tier reads, that it cannot be revoked, that two devices that issue
     * under one version can hand out one address, and for one version the point it was dedicated at and the versions before it
     */
    std::string terms;
    /**
     * what the publication of a payment KEM version decides about these bytes
     */
    std::vector<std::string> lines;
};


/**
 * A part of a second auditor's list on one token.
 */
struct PqzSecondAuditorListRequest {
    std::string chain;
    std::string token;
    /**
     * the second auditor's UA; the list is public
     */
    std::string ua;
    /**
     * the first position to read: 0, then the last answer's `next`
     */
    uint64_t from;
};


/**
 * A registration as the registry holds it (`registration_of`).
 */
struct RegistrationState {
    bool registered;
    /**
     * the hash commit of the KEM key (`attrs.kemPkHash`, `0x` + 64 hex; all zero: none)
     */
    std::string kem_pk_hash;
    /**
     * the KEM key of version 0 is stored (a commit filled, or the full key given at `register`)
     */
    bool kem_stored;
    /**
     * the PQZ key of version 0 has its proof stored (`pqzPopOf`; owner 2026-11-19, S2)
     */
    bool pqz_pop_stored;
    /**
     * and a PoP verifier checked it (`pqzKeyAt(…).proven`; false on a chain with none)
     */
    bool pqz_proven;
};


/**
 * `restore`: seed `seed` on chain `chain` (a chain profile key): the UA keys `kinds` of wallet `account`, `gap` (at most 1024, the
 * usual 20) past the last registered index.
 */
struct Restore {
    std::string seed;
    std::string chain;
    std::vector<uint16_t> kinds;
    uint32_t account;
    uint32_t gap;
};


/**
 * A secure-element key's handle and public key data (`p256` 0x0101).
 */
struct SePublic {
    std::string handle;
    std::vector<uint8_t> key_data;
};


/**
 * A hidden set: its own session id, used in every reference to it; never written.
 */
struct SessionSet {
    std::string id;
};


/**
 * A signed order: its hash, the order as signed (named-field JSON) and its signature (a `UASig` JSON for a 32-byte `from`,
 * else `0x` hex).
 */
struct SignedOrder {
    std::string order_hash;
    std::string order;
    std::string signature;
};


/**
 * A signed rescue-vault operation: its typed digest and the admin's 65-byte signature, both `0x` hex.
 */
struct SignedRescue {
    std::string digest;
    std::string signature;
};


/**
 * An item and its revision (its JSON `rev`; `u64::MAX` when the bytes hold none, so no `put_if` matches it).
 */
struct StoredItem {
    std::vector<uint8_t> bytes;
    uint64_t rev;
};


/**
 * What the seller's own key opened of the payment, in shielded units.
 */
struct TaxOpened {
    uint64_t net;
    /**
     * on a token with the opening alone
     */
    std::optional<uint64_t> tax;
};


/**
 * A token as the wallet shows it.
 */
struct TokenInfo {
    /**
     * `0x` + 40 hex, lower case
     */
    std::string address;
    std::string name;
    std::string symbol;
    uint8_t decimals;
    /**
     * on the chain profile's reviewed list
     */
    bool listed;
    /**
     * what a screen shows: the symbol, with `[unlisted]` before an unlisted one's
     */
    std::string display;
};


/**
 * Where a UA's record and its PQZ attachment live, as the bound registry's one walk answers (`holderOf`, §11.1).
 */
struct UaLine {
    /**
     * the generation holding the record (`0x` + 40 hex): the target of a key write, where its record is read
     */
    std::string holder;
    uint16_t kind;
    /**
     * the record's PQZ home (§11.2): the target of a PQZ write, where its attachment is read; `None`: no home on the walk
     */
    std::optional<std::string> pqz_home;
};


struct UserProfileInfo {
    std::string id;
    std::string name;
    bool protected_;
    bool hidden;
};


/**
 * The auditor's scan of one pool.
 */
struct ZetherAnonAuditRequest {
    /**
     * the open set and its Zether account whose key is the auditor's
     */
    std::string seed;
    uint32_t account;
    std::string chain;
    /**
     * the Zether token, `0x` + 40 hex
     */
    std::string token;
    /**
     * the device's discrete-log table and bound, as `zether_balance`'s (none: the prover's)
     */
    std::optional<uint32_t> table_bits;
    std::optional<uint32_t> bound_bits;
};


/**
 * The reference string a chain's pool proofs are made with, as far as this process has it.
 */
struct ZetherAnonReference {
    /**
     * its bytes, the length a load holds a source to
     */
    uint64_t size;
    /**
     * the bytes that arrived from the source asked last: never above `size`, and never less than before under one `start`
     */
    uint64_t received;
    /**
     * the sources asked so far in this process; one more: `received` began again, at another source or in another load
     */
    uint32_t start;
    bool loaded;
};


/**
 * One balance entry for its auditor to read, by its place alone.
 */
struct ZetherAuditReadRequest {
    /**
     * the seed and its Zether account whose key is the auditor's
     */
    std::string seed;
    uint32_t account;
    std::string chain;
    std::string token;
    /**
     * the account that made the entry, and its send counter then
     */
    std::string from_ua;
    uint64_t send_counter;
    /**
     * the BSGS table and bound bits (`None`: the facade's defaults for this target)
     */
    std::optional<uint32_t> table_bits;
    std::optional<uint32_t> bound_bits;
};


/**
 * A decrypted balance, for the holder only.
 */
struct ZetherBalance {
    /**
     * the smallest unit, decimal
     */
    std::string amount;
    /**
     * the final block the words were read at
     */
    uint64_t block;
    /**
     * the account's `accSeq` at that block (what a balance cache stores)
     */
    uint64_t acc_seq;
};


/**
 * A balance read (spec §9.4).
 */
struct ZetherBalanceRequest {
    std::string seed;
    uint32_t account;
    std::string chain;
    /**
     * the token, `0x` + 40 hex
     */
    std::string token;
    /**
     * the pending balance (received, not rolled over) instead of the spendable one
     */
    bool pending;
    /**
     * the BSGS table and bound bits (`None`: the facade's defaults for this target)
     */
    std::optional<uint32_t> table_bits;
    std::optional<uint32_t> bound_bits;
};


/**
 * A Zether key's public parts.
 */
struct ZetherKeyInfo {
    /**
     * the UA of kind `zether-bls12381` (0x0141), `0x` + 64 hex
     */
    std::string ua;
    /**
     * `Y = [x]G`, 128 bytes, `0x` hex
     */
    std::string y;
};


/**
 * The owner's roll-over (`ZetherRollOver`, its direct call `mtxRollOverSigned`; or with `relayed`, `UARollOverSigned`): every
 * pending entry up to the account's `pendingSeq` at the final block, signed by the Zether UA under `zether-owner` (owner
 * 2026-11-19, C3).
 */
struct ZetherOwnerRollOver {
    std::string seed;
    uint32_t account;
    std::string chain;
    std::string token;
    uint64_t valid_until_block;
};


/**
 * The owner's roll-over mode (`ZetherSetRollOverMode`; or `UASetRollOverMode`): `mode` 0 PUBLIC, 1 OWNER_ONLY.
 */
struct ZetherOwnerSetMode {
    std::string seed;
    uint32_t account;
    std::string chain;
    std::string token;
    uint8_t mode;
    uint64_t valid_until_block;
};


/**
 * One transfer to build: the auditor it names, how it was chosen (`sender:own`, `recipient:shared`, `listed`, …) and its
 * recipients.
 */
struct ZetherPaymentAuditor {
    std::string auditor_ua;
    std::string chosen;
    std::vector<std::string> to_uas;
};


/**
 * One entry for a member of an `msig` second auditor to check.
 */
struct ZetherSecondAuditorCheckRequest {
    /**
     * the group's Zether public key, 128 bytes
     */
    std::string y;
    std::string chain;
    std::string token;
    std::string entry_ref;
};


/**
 * A part of a second auditor's list on one token.
 */
struct ZetherSecondAuditorListRequest {
    std::string chain;
    std::string token;
    /**
     * the second auditor's UA; the list is public
     */
    std::string ua;
    /**
     * the first position to read: 0, then the last answer's `next`
     */
    uint64_t from;
};


/**
 * The credits of one Zether account to read, in the order they arrived.
 */
struct ZetherTaxCreditsRequest {
    std::string seed;
    uint32_t account;
    std::string chain;
    std::string token;
    /**
     * the last `pendingSeq` the caller has handled; 0 for the first call
     */
    uint64_t handled;
    /**
     * the BSGS table and bound bits (`None`: the facade's defaults for this target)
     */
    std::optional<uint32_t> table_bits;
    std::optional<uint32_t> bound_bits;
};


/**
 * A seller's invoice to make.
 */
struct ZetherTaxInvoiceRequest {
    std::string seed;
    uint32_t account;
    std::string chain;
    std::string token;
    /**
     * the price before tax, decimal public base units; `None`: the buyer's word
     */
    std::optional<std::string> amount;
    /**
     * the tax as a rate or as an amount beside a price, or neither
     */
    std::optional<uint32_t> tax_rate_ppm;
    std::optional<std::string> tax_amount;
    /**
     * the seller's `payNo`, `0x` + 64 hex, committed to with a fresh salt; `None`: no reference
     */
    std::optional<std::string> pay_no;
    std::optional<std::string> payer;
    /**
     * unix seconds
     */
    std::optional<uint64_t> valid_until;
    /**
     * sign it with the account's Zether key, the key that also spends
     */
    bool sign;
};


/**
 * A credit against an invoice. The seller delivers on `paid` alone.
 */
struct ZetherTaxMatch {
    bool net;
    bool class_;
    /**
     * the words of the landing match the tax the invoice states; true where it states none
     */
    bool tax;
    bool reference;
    bool paid;
};


/**
 * The taxed payments of one Zether account to list, by its own send counter.
 */
struct ZetherTaxSentRequest {
    std::string seed;
    uint32_t account;
    std::string chain;
    std::string token;
    /**
     * the first counter to read: 0 after a restore, then the last answer's `next`
     */
    uint64_t from;
    /**
     * the BSGS table and bound bits (`None`: the facade's defaults for this target)
     */
    std::optional<uint32_t> table_bits;
    std::optional<uint32_t> bound_bits;
};

namespace uniffi {
struct FfiConverterAccountRow;
} // namespace uniffi

/**
 * An account row, by shape (spec §6.1), each with its fields in the written order.
 */
struct AccountRow {
    friend uniffi::FfiConverterAccountRow;
    struct kUa {
        std::string id;
        std::string name;
        uint64_t kind;
        uint64_t account;
        uint64_t index;
        std::string ua;
    };
    struct kNative {
        std::string id;
        std::string name;
        std::string network;
        uint64_t index;
        std::optional<uint64_t> coin_type;
        std::optional<uint64_t> change;
        std::optional<std::string> path;
        std::optional<uint64_t> ss58_prefix;
        std::string address;
    };
    struct kKey {
        std::string id;
        std::string name;
        uint64_t kind;
        std::string key_data;
        std::optional<std::string> credential_id;
        std::optional<std::string> handle;
        std::string ua;
    };
    struct kWatch {
        std::string id;
        std::string name;
        std::string watch;
    };
    AccountRow(kUa variant): variant(variant) {}
    AccountRow(kNative variant): variant(variant) {}
    AccountRow(kKey variant): variant(variant) {}
    AccountRow(kWatch variant): variant(variant) {}

    AccountRow(const AccountRow &other): variant(other.variant) {}
    AccountRow(AccountRow &&other): variant(std::move(other.variant)) {}

    AccountRow &operator=(const AccountRow &other) {
        variant = other.variant;
        return *this;
    }

    AccountRow &operator=(AccountRow &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kUa, kNative, kKey, kWatch> &get_variant() const {
        return variant;
    }

private:
    std::variant<kUa, kNative, kKey, kWatch> variant;

    AccountRow();
};

namespace uniffi {
struct FfiConverterAnonReceiveStep;
} // namespace uniffi

/**
 * A step of a receive call, in the order it must land.
 */
struct AnonReceiveStep {
    friend uniffi::FfiConverterAnonReceiveStep;
    /**
     * the registry's `setPaymentKemKey` of the version
     */
    struct kPublishKem {
        uint64_t version;
        std::string kem_pk_hash;
    };
    /**
     * the request given to the payer off chain; nothing sent
     */
    struct kRequest {
        uint64_t version;
        uint32_t k;
    };
    /**
     * the registry's `setPaymentRequest` under the version; `kem_pk_hash` zero for one that names no key
     */
    struct kPublishRequest {
        uint64_t version;
        uint32_t k;
        std::string kem_pk_hash;
    };
    AnonReceiveStep(kPublishKem variant): variant(variant) {}
    AnonReceiveStep(kRequest variant): variant(variant) {}
    AnonReceiveStep(kPublishRequest variant): variant(variant) {}

    AnonReceiveStep(const AnonReceiveStep &other): variant(other.variant) {}
    AnonReceiveStep(AnonReceiveStep &&other): variant(std::move(other.variant)) {}

    AnonReceiveStep &operator=(const AnonReceiveStep &other) {
        variant = other.variant;
        return *this;
    }

    AnonReceiveStep &operator=(AnonReceiveStep &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kPublishKem, kRequest, kPublishRequest> &get_variant() const {
        return variant;
    }

private:
    std::variant<kPublishKem, kRequest, kPublishRequest> variant;

    AnonReceiveStep();
};

namespace uniffi {
struct FfiConverterAuthError;
} // namespace uniffi

/**
 * An authenticator's failure; `Unexpected` is a foreign exception inside the app's implementation.
 */
struct AuthError: std::runtime_error {
    friend uniffi::FfiConverterAuthError;

    AuthError() : std::runtime_error("") {}
    AuthError(const std::string &what_arg) : std::runtime_error(what_arg) {}

    virtual ~AuthError() = default;

    virtual void throw_underlying() {
        throw *this;
    }

    

protected:
    virtual int32_t get_variant_idx() const {
        return 0;
    };
};
/**
 * Contains variants of AuthError
 */
namespace auth_error {

struct Refused: AuthError {

    Refused() : AuthError("") {}
    Refused(const std::string &what_arg) : AuthError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 1;
    }
};

struct Cancelled: AuthError {

    Cancelled() : AuthError("") {}
    Cancelled(const std::string &what_arg) : AuthError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 2;
    }
};

struct Unavailable: AuthError {

    Unavailable() : AuthError("") {}
    Unavailable(const std::string &what_arg) : AuthError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 3;
    }
};

struct Unexpected: AuthError {

    Unexpected() : AuthError("") {}
    Unexpected(const std::string &what_arg) : AuthError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 4;
    }
};
} // namespace auth_error

namespace uniffi {
struct FfiConverterDelaySentence;
} // namespace uniffi

/**
 * One delay sentence of a power bit, by name.
 */
struct DelaySentence {
    friend uniffi::FfiConverterDelaySentence;
    /**
     * `atOnce`: the delay is 0, a holder's change applies at once
     */
    struct kAtOnce {
    };
    /**
     * the change applies after `delay` seconds, the longer of the factory's notice period and the token's grant delay
     */
    struct kAfter {
        uint64_t delay;
    };
    /**
     * `singleKey`: the holder is a single key
     */
    struct kSingleKey {
    };
    /**
     * `locked`: the bit is locked and the admin is gone; nobody can revoke its holders
     */
    struct kLocked {
    };
    /**
     * a bit of the table without delay sentences
     */
    struct kNoDelay {
    };
    /**
     * a bit the table does not know
     */
    struct kUnknown {
    };
    DelaySentence(kAtOnce variant): variant(variant) {}
    DelaySentence(kAfter variant): variant(variant) {}
    DelaySentence(kSingleKey variant): variant(variant) {}
    DelaySentence(kLocked variant): variant(variant) {}
    DelaySentence(kNoDelay variant): variant(variant) {}
    DelaySentence(kUnknown variant): variant(variant) {}

    DelaySentence(const DelaySentence &other): variant(other.variant) {}
    DelaySentence(DelaySentence &&other): variant(std::move(other.variant)) {}

    DelaySentence &operator=(const DelaySentence &other) {
        variant = other.variant;
        return *this;
    }

    DelaySentence &operator=(DelaySentence &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kAtOnce, kAfter, kSingleKey, kLocked, kNoDelay, kUnknown> &get_variant() const {
        return variant;
    }

private:
    std::variant<kAtOnce, kAfter, kSingleKey, kLocked, kNoDelay, kUnknown> variant;

    DelaySentence();
};

namespace uniffi {
struct FfiConverterExportTarget;
} // namespace uniffi

/**
 * Where an export goes (spec §10.1): a new file at a path (native); the share sheet of mobile and wasm is wave 2.
 */
struct ExportTarget {
    friend uniffi::FfiConverterExportTarget;
    struct kPath {
        std::string v1;
    };
    ExportTarget(kPath variant): variant(variant) {}

    ExportTarget(const ExportTarget &other): variant(other.variant) {}
    ExportTarget(ExportTarget &&other): variant(std::move(other.variant)) {}

    ExportTarget &operator=(const ExportTarget &other) {
        variant = other.variant;
        return *this;
    }

    ExportTarget &operator=(ExportTarget &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kPath> &get_variant() const {
        return variant;
    }

private:
    std::variant<kPath> variant;

    ExportTarget();
};


/**
 * The holder's kind as the app read it from the registry (`singleKey` is per holder: spec set-auditor §4).
 */
enum class HolderKind: int32_t {
    /**
     * a single key (one signer)
     */
    kSingleKey = 1,
    /**
     * a threshold (`msig`) UA
     */
    kThreshold = 2,
    /**
     * a native id with code
     */
    kContract = 3
};

namespace uniffi {
struct FfiConverterImportSource;
} // namespace uniffi

/**
 * An import's file: a path, or its bytes (at most the file bound, [`scaas_profile::FILE_MAX`]).
 */
struct ImportSource {
    friend uniffi::FfiConverterImportSource;
    struct kPath {
        std::string v1;
    };
    struct kBytes {
        std::vector<uint8_t> v1;
    };
    ImportSource(kPath variant): variant(variant) {}
    ImportSource(kBytes variant): variant(variant) {}

    ImportSource(const ImportSource &other): variant(other.variant) {}
    ImportSource(ImportSource &&other): variant(std::move(other.variant)) {}

    ImportSource &operator=(const ImportSource &other) {
        variant = other.variant;
        return *this;
    }

    ImportSource &operator=(ImportSource &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kPath, kBytes> &get_variant() const {
        return variant;
    }

private:
    std::variant<kPath, kBytes> variant;

    ImportSource();
};

namespace uniffi {
struct FfiConverterInvoiceCarrier;
} // namespace uniffi

/**
 * How an invoice reached this device.
 */
struct InvoiceCarrier {
    friend uniffi::FfiConverterInvoiceCarrier;
    /**
     * what was scanned or pasted: a `scaas:` URI of either form, or a `.scaasqr` file's lines
     */
    struct kText {
        std::string text;
    };
    /**
     * a `.scaasqr` file's text, in which a readable URI is no line
     */
    struct kFile {
        std::string text;
    };
    /**
     * a chat's payment request: its parts' bytes, `0x` hex, as the chat core hands them
     */
    struct kChat {
        std::vector<std::string> parts;
    };
    InvoiceCarrier(kText variant): variant(variant) {}
    InvoiceCarrier(kFile variant): variant(variant) {}
    InvoiceCarrier(kChat variant): variant(variant) {}

    InvoiceCarrier(const InvoiceCarrier &other): variant(other.variant) {}
    InvoiceCarrier(InvoiceCarrier &&other): variant(std::move(other.variant)) {}

    InvoiceCarrier &operator=(const InvoiceCarrier &other) {
        variant = other.variant;
        return *this;
    }

    InvoiceCarrier &operator=(InvoiceCarrier &&other) {
        variant = std::move(other.variant);
        return *this;
    }

    /**
     * Returns the variant of this enum
     */
    const std::variant<kText, kFile, kChat> &get_variant() const {
        return variant;
    }

private:
    std::variant<kText, kFile, kChat> variant;

    InvoiceCarrier();
};


enum class ProfilePart: int32_t {
    kSdk = 1,
    kPqChat = 2,
    kPqVault = 3
};

namespace uniffi {
struct FfiConverterSdkError;
} // namespace uniffi

/**
 * An SDK error. `Display` is the code; no variant carries an input, a URL, a body, a key or a ciphertext.
 */
struct SdkError: std::runtime_error {
    friend uniffi::FfiConverterSdkError;

    SdkError() : std::runtime_error("") {}
    SdkError(const std::string &what_arg) : std::runtime_error(what_arg) {}

    virtual ~SdkError() = default;

    virtual void throw_underlying() {
        throw *this;
    }

    

protected:
    virtual int32_t get_variant_idx() const {
        return 0;
    };
};
/**
 * Contains variants of SdkError
 */
namespace sdk_error {

/**
 * A malformed input or configuration (the meaning `scaas-ua` and `scaas-rpc` give the same name).
 */
struct Argument: SdkError {

    Argument() : SdkError("") {}
    Argument(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 1;
    }
};

/**
 * The keystore's `format` or `v` is not `scaas.keystore` / 1 (the meaning of `scaas-ua`'s vault `VaultVersion`).
 */
struct VaultVersion: SdkError {

    VaultVersion() : SdkError("") {}
    VaultVersion(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 2;
    }
};

struct VaultFormat: SdkError {

    VaultFormat() : SdkError("") {}
    VaultFormat(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 3;
    }
};

struct VaultIo: SdkError {

    VaultIo() : SdkError("") {}
    VaultIo(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 4;
    }
};

struct StoreConflict: SdkError {

    StoreConflict() : SdkError("") {}
    StoreConflict(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 5;
    }
};

struct KeystoreMismatch: SdkError {

    KeystoreMismatch() : SdkError("") {}
    KeystoreMismatch(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 6;
    }
};

struct KeystoreRollback: SdkError {

    KeystoreRollback() : SdkError("") {}
    KeystoreRollback(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 7;
    }
};

struct AccountUnverified: SdkError {

    AccountUnverified() : SdkError("") {}
    AccountUnverified(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 8;
    }
};

struct SeedUnknown: SdkError {

    SeedUnknown() : SdkError("") {}
    SeedUnknown(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 9;
    }
};

struct SeedExists: SdkError {

    SeedExists() : SdkError("") {}
    SeedExists(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 10;
    }
};

struct LabelTaken: SdkError {

    LabelTaken() : SdkError("") {}
    LabelTaken(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 11;
    }
};

struct ConfirmationMissing: SdkError {

    ConfirmationMissing() : SdkError("") {}
    ConfirmationMissing(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 12;
    }
};

struct MnemonicInvalid: SdkError {

    MnemonicInvalid() : SdkError("") {}
    MnemonicInvalid(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 13;
    }
};

struct VaultPassphraseWeak: SdkError {

    VaultPassphraseWeak() : SdkError("") {}
    VaultPassphraseWeak(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 14;
    }
};

struct DerivationPassphraseShort: SdkError {

    DerivationPassphraseShort() : SdkError("") {}
    DerivationPassphraseShort(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 15;
    }
};

struct OriginSignature: SdkError {

    OriginSignature() : SdkError("") {}
    OriginSignature(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 16;
    }
};

struct AuthenticatorRefused: SdkError {

    AuthenticatorRefused() : SdkError("") {}
    AuthenticatorRefused(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 17;
    }
};

struct ChainUnknown: SdkError {

    ChainUnknown() : SdkError("") {}
    ChainUnknown(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 18;
    }
};

struct ChainProfileMismatch: SdkError {

    ChainProfileMismatch() : SdkError("") {}
    ChainProfileMismatch(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 19;
    }
};

struct FeatureMissing: SdkError {

    FeatureMissing() : SdkError("") {}
    FeatureMissing(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 20;
    }
};

struct PreparedStale: SdkError {

    PreparedStale() : SdkError("") {}
    PreparedStale(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 21;
    }
};

struct PreparedUnknown: SdkError {

    PreparedUnknown() : SdkError("") {}
    PreparedUnknown(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 22;
    }
};

struct OpaqueCallRefused: SdkError {

    OpaqueCallRefused() : SdkError("") {}
    OpaqueCallRefused(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 23;
    }
};

struct FeeAboveCap: SdkError {

    FeeAboveCap() : SdkError("") {}
    FeeAboveCap(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 24;
    }
};

/**
 * a transaction above one of the chain's caps. A link, a step B or a step 2 of a pool refused so stays owed: the same call answers it
 * once the chain takes it
 */
struct GasAboveTxCap: SdkError {

    GasAboveTxCap() : SdkError("") {}
    GasAboveTxCap(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 25;
    }
};

struct PayerDelegated: SdkError {

    PayerDelegated() : SdkError("") {}
    PayerDelegated(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 26;
    }
};

/**
 * No path takes the operation. A Zether pool entry has two (ZAP-0059 "The own account"): a gateway that lists it, or the user's own
 * account, chosen in its request or by `SubmitPath::SelfRelay`; the SDK takes neither in place of the other.
 */
struct SubmitPathNone: SdkError {

    SubmitPathNone() : SdkError("") {}
    SubmitPathNone(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 27;
    }
};

struct VerdictRefused: SdkError {

    VerdictRefused() : SdkError("") {}
    VerdictRefused(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 28;
    }
};

struct TxTypeRefused: SdkError {

    TxTypeRefused() : SdkError("") {}
    TxTypeRefused(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 29;
    }
};

struct KindDisabled: SdkError {

    KindDisabled() : SdkError("") {}
    KindDisabled(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 30;
    }
};

struct RawDigestRefused: SdkError {

    RawDigestRefused() : SdkError("") {}
    RawDigestRefused(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 31;
    }
};

struct AppDomainRefused: SdkError {

    AppDomainRefused() : SdkError("") {}
    AppDomainRefused(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 32;
    }
};

struct AppPurposeRefused: SdkError {

    AppPurposeRefused() : SdkError("") {}
    AppPurposeRefused(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 33;
    }
};

struct AppSaltMismatch: SdkError {

    AppSaltMismatch() : SdkError("") {}
    AppSaltMismatch(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 34;
    }
};

struct AppHandleForeign: SdkError {

    AppHandleForeign() : SdkError("") {}
    AppHandleForeign(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 35;
    }
};

struct AppLabelRefused: SdkError {

    AppLabelRefused() : SdkError("") {}
    AppLabelRefused(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 36;
    }
};

struct AppKeyUsage: SdkError {

    AppKeyUsage() : SdkError("") {}
    AppKeyUsage(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 37;
    }
};

struct AppArenaFull: SdkError {

    AppArenaFull() : SdkError("") {}
    AppArenaFull(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 38;
    }
};

struct KemKeyGone: SdkError {

    KemKeyGone() : SdkError("") {}
    KemKeyGone(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 39;
    }
};

struct ReceiverUnregistered: SdkError {

    ReceiverUnregistered() : SdkError("") {}
    ReceiverUnregistered(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 40;
    }
};

struct RegistrationUaMismatch: SdkError {

    RegistrationUaMismatch() : SdkError("") {}
    RegistrationUaMismatch(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 41;
    }
};

struct RegistrationKindDisabled: SdkError {

    RegistrationKindDisabled() : SdkError("") {}
    RegistrationKindDisabled(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 42;
    }
};

struct RegistrationPopInvalid: SdkError {

    RegistrationPopInvalid() : SdkError("") {}
    RegistrationPopInvalid(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 43;
    }
};

struct RegistrationKemMissing: SdkError {

    RegistrationKemMissing() : SdkError("") {}
    RegistrationKemMissing(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 44;
    }
};

struct AbiMismatch: SdkError {

    AbiMismatch() : SdkError("") {}
    AbiMismatch(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 45;
    }
};

/**
 * No better name (a failed task included); carries nothing.
 */
struct Internal: SdkError {

    Internal() : SdkError("") {}
    Internal(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 46;
    }
};

/**
 * An account row whose key (the same UA, native key or watched id) the seed lists already (owner 2026-11-18, Q1).
 */
struct AccountExists: SdkError {

    AccountExists() : SdkError("") {}
    AccountExists(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 47;
    }
};

/**
 * A relayed operation's quote found no row of the gas table for its key (entry, domain kind, signer kind, fresh lane;
 * owner 2026-11-18, ruling 1; owner 2026-11-19, ruling B).
 */
struct GasUnquoted: SdkError {

    GasUnquoted() : SdkError("") {}
    GasUnquoted(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 48;
    }
};

/**
 * An operation's `validUntil` already past on the chain's latest block time, or further ahead than the chain's window from
 * the earlier of that time and the SDK's clock (owner 2026-11-19, T13b ruling 1; its Change of 2026-11-30).
 */
struct ValidUntilRefused: SdkError {

    ValidUntilRefused() : SdkError("") {}
    ValidUntilRefused(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 49;
    }
};

/**
 * A confidential token the chain profile's factory does not catalogue as a token of the family, or whose code is not the
 * factory's clone (spec §9.4 R5; owner 2026-11-19, C4).
 */
struct TokenUncatalogued: SdkError {

    TokenUncatalogued() : SdkError("") {}
    TokenUncatalogued(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 50;
    }
};

/**
 * A UA whose registry record does not hold the key the read expects: the holder's leg not the handle's key, or a recipient's
 * record not its UA's key (spec §9.4 R6; owner 2026-11-19, C4).
 */
struct LegKeyMismatch: SdkError {

    LegKeyMismatch() : SdkError("") {}
    LegKeyMismatch(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 51;
    }
};

/**
 * A `SmartKeyAccount` entry's signer that is not a key of the account (owner 2026-11-19, P2).
 */
struct SignerNotAccountKey: SdkError {

    SignerNotAccountKey() : SdkError("") {}
    SignerNotAccountKey(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 52;
    }
};

/**
 * A PQZ token with the sealed opening (`proofSystemId` `PQZL_SPLIT_ID`, CTR-PQZ-0038): its keys and debits are the `pqz3k`
 * handles', not built in the SDK yet (P-T16-4, controller call 2026-11-19). A taxed payment, and the list of those made, answers
 * it too for a token with its own key and no opening: no call takes the holder's acceptance of that key yet.
 */
struct PqzOpeningUnsupported: SdkError {

    PqzOpeningUnsupported() : SdkError("") {}
    PqzOpeningUnsupported(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 53;
    }
};

/**
 * An `msig` slot (or an inner leaf) that is not both enabled and accepted: it cannot sign (spec §15; M2, owner 2026-11-19).
 */
struct MsigSlotInactive: SdkError {

    MsigSlotInactive() : SdkError("") {}
    MsigSlotInactive(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 54;
    }
};

/**
 * A gas table's verify row without `sig_bytes` (owner 2026-11-19, A4): every verify row states its signature's length.
 */
struct GasSigBytesMissing: SdkError {

    GasSigBytesMissing() : SdkError("") {}
    GasSigBytesMissing(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 55;
    }
};

/**
 * A self-relay whose gas, recomputed after signing from the signed calldata (the real signature's length; owner
 * 2026-11-19, G3), exceeds `Limits::max_gas`: nothing written or sent.
 */
struct SignedGasAboveCap: SdkError {

    SignedGasAboveCap() : SdkError("") {}
    SignedGasAboveCap(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 56;
    }
};

/**
 * A gas table's row with `per_item` but no `item`, or the reverse (owner 2026-11-19, I1).
 */
struct GasItemUnpaired: SdkError {

    GasItemUnpaired() : SdkError("") {}
    GasItemUnpaired(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 57;
    }
};

/**
 * A gas table's row whose `item` names no count the SDK reads (owner 2026-11-19, I1).
 */
struct GasItemUnknown: SdkError {

    GasItemUnknown() : SdkError("") {}
    GasItemUnknown(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 58;
    }
};

/**
 * An operation whose gas row grows with a count (`per_item`) that the SDK cannot read from the operation, or above
 * 65,536 (owner 2026-11-19, I1): refused, never quoted without it.
 */
struct GasCountUnknown: SdkError {

    GasCountUnknown() : SdkError("") {}
    GasCountUnknown(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 59;
    }
};

/**
 * bls12381-multi (plan Task 17): the valid partials' weight is below the group's threshold
 */
struct BlsMultiBelowThreshold: SdkError {

    BlsMultiBelowThreshold() : SdkError("") {}
    BlsMultiBelowThreshold(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 60;
    }
};

/**
 * A gas table with a key outside the format, at the top, on a row or inside a row's part (PR A review, finding 1): an
 * unknown part is refused, never dropped from a quote.
 */
struct GasFieldUnknown: SdkError {

    GasFieldUnknown() : SdkError("") {}
    GasFieldUnknown(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 61;
    }
};

/**
 * A registration of a kind whose home (`kindHome(kind)`) is another generation than the bound registry: that registry
 * carries it verify-only, or not at all (spec 2026-11-19-registry-verify-only-kinds §12, CTR-UA-0065); nothing is sent.
 */
struct RegistrationVerifyOnly: SdkError {

    RegistrationVerifyOnly() : SdkError("") {}
    RegistrationVerifyOnly(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 62;
    }
};

/**
 * A UA no generation of the bound registry's line holds (`holderOf(ua)` answers no holder, §11.1).
 */
struct UaUnregistered: SdkError {

    UaUnregistered() : SdkError("") {}
    UaUnregistered(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 63;
    }
};

/**
 * A PQZ write or read of a UA whose record has no PQZ home on the bound registry's walk (`pqzHomeOf(ua)` 0, §11.2).
 */
struct PqzHomeNone: SdkError {

    PqzHomeNone() : SdkError("") {}
    PqzHomeNone(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 64;
    }
};

/**
 * An order, a cancel or a liquidity order naming a DEX that is not on the chain profile's list, or a wrap order whose
 * wrapped token is not on its wrapper list (CLI-SGN-0035): refused before anything is signed (plan T17).
 */
struct DexNotListed: SdkError {

    DexNotListed() : SdkError("") {}
    DexNotListed(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 65;
    }
};

/**
 * A PQZ auditor consent whose auditor is a native (address) key (controller call, owner auto-run 2026-11-19): a native id
 * holds no PQZ key (CTR-UA-0032), so the token refuses it on chain anyway; refused before anything is read or signed.
 */
struct PqzAuditorNative: SdkError {

    PqzAuditorNative() : SdkError("") {}
    PqzAuditorNative(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 66;
    }
};

/**
 * A registration step whose gas (regular + state) is above 66 % of the chain's block gas limit (owner 2026-11-20,
 * 2026-12-02): a registration carrying its PQZ key's proof above it goes in two steps, and a step above it alone is
 * refused, nothing sent.
 */
struct GasAboveBlockShare: SdkError {

    GasAboveBlockShare() : SdkError("") {}
    GasAboveBlockShare(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 67;
    }
};

/**
 * An imported operation (spec §27.5 (c), owner 2026-11-22, Q-R3) of a kind the importer's family cannot show and check
 * before sending, a confidential one (Zether, PQZ), or a struct or entry the family's rows do not hold.
 */
struct ImportKindRefused: SdkError {

    ImportKindRefused() : SdkError("") {}
    ImportKindRefused(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 68;
    }
};

/**
 * An imported pay or transfer whose `to` is none of the importer's ids.
 */
struct ImportNotPayee: SdkError {

    ImportNotPayee() : SdkError("") {}
    ImportNotPayee(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 69;
    }
};

/**
 * An imported operation whose signed `relayer` is bound to another address than the importer's payer (Soroban binds none).
 */
struct ImportRelayerBound: SdkError {

    ImportRelayerBound() : SdkError("") {}
    ImportRelayerBound(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 70;
    }
};

/**
 * An imported operation with a fee to anyone: a hand-off is fee 0 (spec §27.5 (b)).
 */
struct ImportFeeRefused: SdkError {

    ImportFeeRefused() : SdkError("") {}
    ImportFeeRefused(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 71;
    }
};

/**
 * An imported operation valid for less than the node's 120 s: its `validUntil` on the chain's clock (EVM, a Soroban
 * pay), or its auth entry's expiry ledger (Soroban, a ledger at most each second).
 */
struct ImportExpired: SdkError {

    ImportExpired() : SdkError("") {}
    ImportExpired(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 72;
    }
};

/**
 * An imported operation already spent at the final height: its lane nonce (EVM), its host nonce or `pay_ref` entry
 * (Soroban); it landed, or another operation took the nonce.
 */
struct ImportConsumed: SdkError {

    ImportConsumed() : SdkError("") {}
    ImportConsumed(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 73;
    }
};

/**
 * An imported operation the simulation from the payer refused: the chain's judgement of the signature and the effect.
 */
struct ImportedOpRefused: SdkError {

    ImportedOpRefused() : SdkError("") {}
    ImportedOpRefused(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 74;
    }
};

/**
 * An Arweave upload above the free tier, or refused there, with no payer: none configured, or the operator's node payer
 * off (NODE-SPN-0005; CLI-SDK-0021).
 */
struct PayerUnavailable: SdkError {

    PayerUnavailable() : SdkError("") {}
    PayerUnavailable(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 75;
    }
};

/**
 * An Arweave upload the bundler refused for payment (HTTP 402): the user's own credits, or a payer's approval, are missing.
 */
struct PaymentRequired: SdkError {

    PaymentRequired() : SdkError("") {}
    PaymentRequired(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 76;
    }
};

/**
 * An Arweave upload no bundler accepted, for a reason other than payment.
 */
struct UploadRejected: SdkError {

    UploadRejected() : SdkError("") {}
    UploadRejected(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 77;
    }
};

/**
 * A kept Arweave upload still unsettled after its last re-post (C20): shown; the bytes stay kept.
 */
struct UploadUnsettled: SdkError {

    UploadUnsettled() : SdkError("") {}
    UploadUnsettled(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 78;
    }
};

/**
 * A data item that is not one `scaas-ua` built: its verifying parser refused it, or it carries a target, an anchor or a
 * tag, or its object is no bucket's (CLI-UAL-0064): `scaas-ua`'s code for an item it built.
 */
struct ArweaveItem: SdkError {

    ArweaveItem() : SdkError("") {}
    ArweaveItem(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 79;
    }
};

/**
 * A file or object above the platform's cap or the store's largest object (CLI-UAL-0065): `scaas-ua`'s code.
 */
struct FileTooLarge: SdkError {

    FileTooLarge() : SdkError("") {}
    FileTooLarge(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 80;
    }
};

/**
 * A file object or plaintext whose SHA-256 is not the signed one (CLI-UAL-0065): `scaas-ua`'s code.
 */
struct FileHashMismatch: SdkError {

    FileHashMismatch() : SdkError("") {}
    FileHashMismatch(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 81;
    }
};

/**
 * a `*_blocking` call whose cancel token fired (spec §16.1, feature `sync-api`); the work goes on as a dropped future
 */
struct Cancelled: SdkError {

    Cancelled() : SdkError("") {}
    Cancelled(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 82;
    }
};

struct ProfileInUse: SdkError {

    ProfileInUse() : SdkError("") {}
    ProfileInUse(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 83;
    }
};

struct ProfileOpen: SdkError {

    ProfileOpen() : SdkError("") {}
    ProfileOpen(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 84;
    }
};

/**
 * a `--profile` name or id with no visible profile
 */
struct ProfileUnknown: SdkError {

    ProfileUnknown() : SdkError("") {}
    ProfileUnknown(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 85;
    }
};

struct ProfileNameTaken: SdkError {

    ProfileNameTaken() : SdkError("") {}
    ProfileNameTaken(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 86;
    }
};

struct ProfileNameInvalid: SdkError {

    ProfileNameInvalid() : SdkError("") {}
    ProfileNameInvalid(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 87;
    }
};

struct ProfileLimit: SdkError {

    ProfileLimit() : SdkError("") {}
    ProfileLimit(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 88;
    }
};

struct ProfileHiddenLimit: SdkError {

    ProfileHiddenLimit() : SdkError("") {}
    ProfileHiddenLimit(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 89;
    }
};

struct ProfilePartFull: SdkError {

    ProfilePartFull() : SdkError("") {}
    ProfilePartFull(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 90;
    }
};

struct ProfileRootUnsafe: SdkError {

    ProfileRootUnsafe() : SdkError("") {}
    ProfileRootUnsafe(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 91;
    }
};

struct ProfilePassphraseRequired: SdkError {

    ProfilePassphraseRequired() : SdkError("") {}
    ProfilePassphraseRequired(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 92;
    }
};

struct ProfilePassphraseWeak: SdkError {

    ProfilePassphraseWeak() : SdkError("") {}
    ProfilePassphraseWeak(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 93;
    }
};

struct ProfileFormat: SdkError {

    ProfileFormat() : SdkError("") {}
    ProfileFormat(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 94;
    }
};

struct ProfileVersion: SdkError {

    ProfileVersion() : SdkError("") {}
    ProfileVersion(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 95;
    }
};

struct ProfileKdfTooLarge: SdkError {

    ProfileKdfTooLarge() : SdkError("") {}
    ProfileKdfTooLarge(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 96;
    }
};

struct ProfileKdfOutOfMemory: SdkError {

    ProfileKdfOutOfMemory() : SdkError("") {}
    ProfileKdfOutOfMemory(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 97;
    }
};

struct ProfileSearchTooLarge: SdkError {

    ProfileSearchTooLarge() : SdkError("") {}
    ProfileSearchTooLarge(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 98;
    }
};

struct ProfileImportOpen: SdkError {

    ProfileImportOpen() : SdkError("") {}
    ProfileImportOpen(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 99;
    }
};

struct ProfileExportTooLarge: SdkError {

    ProfileExportTooLarge() : SdkError("") {}
    ProfileExportTooLarge(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 100;
    }
};

struct ProfileLocked: SdkError {

    ProfileLocked() : SdkError("") {}
    ProfileLocked(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 101;
    }
};

/**
 * a writer that waited 120 s on a re-seal
 */
struct ProfileBusy: SdkError {

    ProfileBusy() : SdkError("") {}
    ProfileBusy(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 102;
    }
};

struct KeyLocked: SdkError {

    KeyLocked() : SdkError("") {}
    KeyLocked(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 103;
    }
};

/**
 * user-profiles spec §7.2 "Errors": the store codes `StoreError::ProfileRollback` and `ProfileDamaged`, by name
 */
struct ProfileRollback: SdkError {

    ProfileRollback() : SdkError("") {}
    ProfileRollback(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 104;
    }
};

struct ProfileDamaged: SdkError {

    ProfileDamaged() : SdkError("") {}
    ProfileDamaged(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 105;
    }
};

/**
 * a hidden name and passphrase that open two or more hidden profiles (owner 2026-11-28): `hidden_matches` lists them
 */
struct ProfileHiddenAmbiguous: SdkError {

    ProfileHiddenAmbiguous() : SdkError("") {}
    ProfileHiddenAmbiguous(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 106;
    }
};

/**
 * a user profile setting's credential names an environment variable that is not set (review B-3, plan W7)
 */
struct CredentialMissing: SdkError {

    CredentialMissing() : SdkError("") {}
    CredentialMissing(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 107;
    }
};

/**
 * a user profile setting's credential file is not a regular file, cannot be read, is above 64 KiB or is group- or
 * world-readable (review B-3, plan W7)
 */
struct CredentialFileReadable: SdkError {

    CredentialFileReadable() : SdkError("") {}
    CredentialFileReadable(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 108;
    }
};

/**
 * public wraps (PWR-0015): the request records that the underlying charges the sender a fee on top of the amount; nothing
 * is built
 */
struct UnderlyingFeeOnTop: SdkError {

    UnderlyingFeeOnTop() : SdkError("") {}
    UnderlyingFeeOnTop(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 109;
    }
};

/**
 * public wraps (PWR-0005): a send reverted and the next simulation is not complete, three sends left something to make, or a
 * receipt did not come; the next call reads what landed
 */
struct PublicWrapsUnfinished: SdkError {

    PublicWrapsUnfinished() : SdkError("") {}
    PublicWrapsUnfinished(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 110;
    }
};

/**
 * a confidential operation past its commitment point (its signed bytes left the SDK, or may have; OPL-0005) keeps this one
 * back until a chain fact ends it: one on the same lane and nonce, or one of the same account that would make this one's
 * proof or signature stale, or this one its, in any `batch`. A cancel of its nonce ends it. An imported one holds until the
 * final block passed its nonce or its deadline, or `Op::follow_imported` and then `Op::state` read its end
 */
struct LaneCommitted: SdkError {

    LaneCommitted() : SdkError("") {}
    LaneCommitted(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 111;
    }
};

/**
 * a payment request whose fields contradict each other: both tax fields, a tax amount without a price, a present zero
 * expiry or reference salt
 */
struct QrMalformed: SdkError {

    QrMalformed() : SdkError("") {}
    QrMalformed(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 112;
    }
};

/**
 * a payment request whose signature is wrong, or by another than its payee: nothing is built
 */
struct QrSignatureInvalid: SdkError {

    QrSignatureInvalid() : SdkError("") {}
    QrSignatureInvalid(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 113;
    }
};

/**
 * a payment request past its expiry
 */
struct QrExpired: SdkError {

    QrExpired() : SdkError("") {}
    QrExpired(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 114;
    }
};

/**
 * a payment request that names another payer
 */
struct QrPayerMismatch: SdkError {

    QrPayerMismatch() : SdkError("") {}
    QrPayerMismatch(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 115;
    }
};

/**
 * a payment request that names another token or chain than the payment's
 */
struct QrTokenNotAllowed: SdkError {

    QrTokenNotAllowed() : SdkError("") {}
    QrTokenNotAllowed(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 116;
    }
};

/**
 * a tax field or a reference on a token that has no live tax class
 */
struct QrFieldUnknown: SdkError {

    QrFieldUnknown() : SdkError("") {}
    QrFieldUnknown(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 117;
    }
};

/**
 * another price than the one a request with a tax amount fixes
 */
struct QrAmountNotAllowed: SdkError {

    QrAmountNotAllowed() : SdkError("") {}
    QrAmountNotAllowed(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 118;
    }
};

/**
 * a price that is no whole number of the token's shielded units
 */
struct QrAmountNotScaled: SdkError {

    QrAmountNotScaled() : SdkError("") {}
    QrAmountNotScaled(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 119;
    }
};

/**
 * a payment request without a signature this wallet could check: built only once the person has confirmed it
 */
struct InvoiceUnsigned: SdkError {

    InvoiceUnsigned() : SdkError("") {}
    InvoiceUnsigned(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 120;
    }
};

/**
 * the terms, the accounts or the keys of a kept taxed payment changed: shown, and nothing is encrypted anew until confirmed
 */
struct TaxReadUnconfirmed: SdkError {

    TaxReadUnconfirmed() : SdkError("") {}
    TaxReadUnconfirmed(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 121;
    }
};

/**
 * a pool's spend log holds an event this build does not know: the page stops, nothing of it is read as another event
 */
struct PoolSpendEventUnknown: SdkError {

    PoolSpendEventUnknown() : SdkError("") {}
    PoolSpendEventUnknown(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 122;
    }
};

/**
 * PQZ anonymity L4 (PQP-0116's last column), nothing sent: a hidden deposit whose step 2 fits no path at its bound, or whose fit
 * was not read
 */
struct AnonDepositUnavailable: SdkError {

    AnonDepositUnavailable() : SdkError("") {}
    AnonDepositUnavailable(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 123;
    }
};

/**
 * a hidden deposit for another owner whose own transaction does not fit; a deposit for oneself carries no delivery
 */
struct AnonPayeeDepositUnfit: SdkError {

    AnonPayeeDepositUnfit() : SdkError("") {}
    AnonPayeeDepositUnfit(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 124;
    }
};

/**
 * a pool transaction whose regular and state gas together are above the chain's block gas limit
 */
struct AnonBlockTooSmall: SdkError {

    AnonBlockTooSmall() : SdkError("") {}
    AnonBlockTooSmall(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 125;
    }
};

/**
 * a mandatory continuation of a withdraw that fits no path at its bound: nothing of the withdraw is sent
 */
struct AnonContinuationUnfit: SdkError {

    AnonContinuationUnfit() : SdkError("") {}
    AnonContinuationUnfit(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 126;
    }
};

/**
 * a ragequit of an `OFFCHAIN` token that does not fit for the depositor's key class; a public one is a call of its own
 */
struct AnonExitUnfit: SdkError {

    AnonExitUnfit() : SdkError("") {}
    AnonExitUnfit(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 127;
    }
};

/**
 * no list of the verifier's signers this configuration reaches is one the token accepts and the chain takes: nothing asked
 */
struct NoFittingPath: SdkError {

    NoFittingPath() : SdkError("") {}
    NoFittingPath(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 128;
    }
};

/**
 * the token's verifier could not be read from the chain: nothing asked
 */
struct RecipientUnverified: SdkError {

    RecipientUnverified() : SdkError("") {}
    RecipientUnverified(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 129;
    }
};

/**
 * a proof handed to this wallet that does not verify, or is longer than its relation's longest: nothing signed
 */
struct ProofNotValid: SdkError {

    ProofNotValid() : SdkError("") {}
    ProofNotValid(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 130;
    }
};

struct HandoffMismatch: SdkError {

    HandoffMismatch() : SdkError("") {}
    HandoffMismatch(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 131;
    }
};

/**
 * The auditor a payment names is not on the token's list now (ABS-0003): never enrolled, disabled, or before its `eta`.
 */
struct AuditorNotListed: SdkError {

    AuditorNotListed() : SdkError("") {}
    AuditorNotListed(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 132;
    }
};

/**
 * The auditor a payment names is not the one its check flag asks for (ABS-0015), or the recipients of one multi-recipient
 * transfer resolve to several: refused before anything is proven.
 */
struct AuditorNotAssigned: SdkError {

    AuditorNotAssigned() : SdkError("") {}
    AuditorNotAssigned(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 133;
    }
};

/**
 * The nonce of a payment that is built again is spent and one of its attempts landed (ABS-0007). Never built on a fresh
 * nonce; `Op::state` of its attempts gives the landing.
 */
struct PaymentLanded: SdkError {

    PaymentLanded() : SdkError("") {}
    PaymentLanded(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 134;
    }
};

/**
 * Zether anonymity L4 Task 1: the refusals of ZAP-0077's last column the SDK owns, spelled as the spec spells them
 * (each refused with nothing sent; their conditions are ZAP-0077's; `HandoffMismatch` is above); `AnonRequestForeign`,
 * `AnonRequestUnverified` and `KemHashMismatch` are also `scaas-ua`'s (the payer's checks), shared;
 * `ViewKeyCheckUnconfirmed` and `AnonRecipientKeyMismatch` are round 2's (verdict Z-1, review Z-13)
 */
struct KemKeyNotOwn: SdkError {

    KemKeyNotOwn() : SdkError("") {}
    KemKeyNotOwn(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 135;
    }
};

struct KemVersionDedicated: SdkError {

    KemVersionDedicated() : SdkError("") {}
    KemVersionDedicated(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 136;
    }
};

struct KemDedicationsUnconfirmed: SdkError {

    KemDedicationsUnconfirmed() : SdkError("") {}
    KemDedicationsUnconfirmed(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 137;
    }
};

struct AnonRequestForeign: SdkError {

    AnonRequestForeign() : SdkError("") {}
    AnonRequestForeign(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 138;
    }
};

struct AnonRequestNone: SdkError {

    AnonRequestNone() : SdkError("") {}
    AnonRequestNone(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 139;
    }
};

struct AnonRequestUnverified: SdkError {

    AnonRequestUnverified() : SdkError("") {}
    AnonRequestUnverified(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 140;
    }
};

struct KemHashMismatch: SdkError {

    KemHashMismatch() : SdkError("") {}
    KemHashMismatch(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 141;
    }
};

struct AspListRefused: SdkError {

    AspListRefused() : SdkError("") {}
    AspListRefused(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 142;
    }
};

struct OpeningRefused: SdkError {

    OpeningRefused() : SdkError("") {}
    OpeningRefused(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 143;
    }
};

struct CustodyAttestationRefused: SdkError {

    CustodyAttestationRefused() : SdkError("") {}
    CustodyAttestationRefused(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 144;
    }
};

struct AnonTierRefused: SdkError {

    AnonTierRefused() : SdkError("") {}
    AnonTierRefused(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 145;
    }
};

struct RegistryReleaseUnsupported: SdkError {

    RegistryReleaseUnsupported() : SdkError("") {}
    RegistryReleaseUnsupported(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 146;
    }
};

struct ViewKeyCheckUnconfirmed: SdkError {

    ViewKeyCheckUnconfirmed() : SdkError("") {}
    ViewKeyCheckUnconfirmed(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 147;
    }
};

struct AnonRecipientKeyMismatch: SdkError {

    AnonRecipientKeyMismatch() : SdkError("") {}
    AnonRecipientKeyMismatch(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 148;
    }
};

/**
 * every gateway of the list holds a live job of the withdraw (ZAP-0060): nothing is built; its attempts are followed on
 */
struct NoFreeRelayer: SdkError {

    NoFreeRelayer() : SdkError("") {}
    NoFreeRelayer(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 149;
    }
};

/**
 * the token refused a taxed payment for a value that a whole new read shows unchanged: the same values are not proven again
 */
struct TaxRefusalStands: SdkError {

    TaxRefusalStands() : SdkError("") {}
    TaxRefusalStands(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 150;
    }
};

/**
 * the balance does not cover a payment and what was received and not rolled over does: roll over, then prepare it again
 */
struct RollOverNeeded: SdkError {

    RollOverNeeded() : SdkError("") {}
    RollOverNeeded(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 151;
    }
};

/**
 * a pool token of a release this SDK does not list: it may hold spends the SDK would leave out of a balance, so none of its
 * pages is read and nothing is shown of it (ZPX-0012)
 */
struct PoolReleaseUnsupported: SdkError {

    PoolReleaseUnsupported() : SdkError("") {}
    PoolReleaseUnsupported(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 152;
    }
};

/**
 * ZAP-0078 (owner 2026-12-25): the index of a Zether pool's kept records is not the last one this wallet wrote in this
 * store (changed, lost, older, another wallet's or store's): never used; a scan writes a pool's again from the chain, a
 * confirmation of the dedications the UA's
 */
struct PoolIndexRefused: SdkError {

    PoolIndexRefused() : SdkError("") {}
    PoolIndexRefused(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 153;
    }
};

/**
 * The nonce of a payment that is built again is spent and none of its attempts landed: another operation, a cancel for one,
 * took it. The payment is not built on a fresh nonce; one that names no earlier attempt is a new payment.
 */
struct PaymentNonceSpent: SdkError {

    PaymentNonceSpent() : SdkError("") {}
    PaymentNonceSpent(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 154;
    }
};

/**
 * `sdk.state` has no room for another operation's row: nothing was proven or sent. Terminal rows leave it by themselves after
 * `limits.state_retention_secs`.
 */
struct StateFull: SdkError {

    StateFull() : SdkError("") {}
    StateFull(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 155;
    }
};

/**
 * PQZ anonymity L4 (PQP-0116's last column, beside the names both pools share above): a payout-key bundle that is not the
 * UA's own current record at the token's scope
 */
struct PayoutBundleNotCurrent: SdkError {

    PayoutBundleNotCurrent() : SdkError("") {}
    PayoutBundleNotCurrent(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 156;
    }
};

/**
 * a hidden payout asked on a note-only request
 */
struct PayoutBundleRequired: SdkError {

    PayoutBundleRequired() : SdkError("") {}
    PayoutBundleRequired(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 157;
    }
};

/**
 * a payout-key bundle whose key is not the one the wallet holds from the pages for its UA and version
 */
struct PayoutBundleMismatch: SdkError {

    PayoutBundleMismatch() : SdkError("") {}
    PayoutBundleMismatch(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 158;
    }
};

/**
 * PQP-0097 (`pqz_signers`): an `OFFCHAIN` token none of whose verifier's signers the chain profile names an endpoint for: no
 * verdict of it can be asked, so nothing was built or sent. A setting of the chain profile, never a word on the operation's fit.
 */
struct SignerPathUnconfigured: SdkError {

    SignerPathUnconfigured() : SdkError("") {}
    SignerPathUnconfigured(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 159;
    }
};

/**
 * an export of an auditor's link evidence in another form than this SDK writes (PFS-0030): none of it is read
 */
struct AuditExportVersion: SdkError {

    AuditExportVersion() : SdkError("") {}
    AuditExportVersion(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 160;
    }
};

/**
 * An order form an `msig` cannot sign on this DEX (CLI-SDK-0041 (2)): one the DEX itself checks, by an address's signature or
 * ERC-1271 (an outside sell token's order, a cancel in the DEX's domain, a liquidity order with an outside input or an
 * input position), and an `msig` has no address. Refused before a slot is asked.
 */
struct MsigDexFormRefused: SdkError {

    MsigDexFormRefused() : SdkError("") {}
    MsigDexFormRefused(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 161;
    }
};

/**
 * A registered derived UA whose kind the entry's receiver rule does not take (spec §7.1; CTR-UA-0027).
 */
struct ReceiverKindNotAccepted: SdkError {

    ReceiverKindNotAccepted() : SdkError("") {}
    ReceiverKindNotAccepted(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 162;
    }
};

/**
 * ABS-0017: an auditor's read on a PQZ token with its own key and no opening, asked without `accept_token_key_exposure`. That key
 * exists only once its holder accepts that the token's verifier can recover it: it was not derived.
 */
struct TokenKeyExposureNotAccepted: SdkError {

    TokenKeyExposureNotAccepted() : SdkError("") {}
    TokenKeyExposureNotAccepted(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 163;
    }
};

/**
 * PQP-0143 point 4: the operation waits for its payout recipient's signature of the verifier request
 * (`pqz_anon_payout_handoff`): none was attached yet, or the one attached expired with no verdict. Nothing was asked
 */
struct RequestAuthDue: SdkError {

    RequestAuthDue() : SdkError("") {}
    RequestAuthDue(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 164;
    }
};

/**
 * PQP-0143 point 4: the recipient's signature handed for the verifier request is not one this device sends: its times passed or are
 * beyond the signers' caps, the operation's last block is not ahead, or it is not the recipient's over this statement and proof.
 * Nothing was asked and nothing sent: the recipient signs again, no proof is made again
 */
struct RequestAuthRefused: SdkError {

    RequestAuthRefused() : SdkError("") {}
    RequestAuthRefused(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 165;
    }
};

/**
 * a payment request whose signature is stated over another digest than its own fields' (QR spec §13)
 */
struct QrDigestMismatch: SdkError {

    QrDigestMismatch() : SdkError("") {}
    QrDigestMismatch(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 166;
    }
};

/**
 * SAU-0004: a payment asked for with a second auditor that names the zero UA.
 */
struct SecondAuditorRequired: SdkError {

    SecondAuditorRequired() : SdkError("") {}
    SecondAuditorRequired(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 167;
    }
};

/**
 * SAU-0070: a call that has no form with a second auditor (a pool deposit, a burn, an unshield, a public withdraw).
 */
struct SecondAuditorFormUnsupported: SdkError {

    SecondAuditorFormUnsupported() : SdkError("") {}
    SecondAuditorFormUnsupported(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 168;
    }
};

/**
 * A taxed payment above a limit of the connected chain, a Zether multi transfer whose compact entry is not, or a payment with a
 * second auditor above one, refused before its proof is made; the figures, the limits and what fits instead (PTX-0041,
 * CLI-SDK-0042, SAU-0070).
 */
struct TxExceedsChainLimit: SdkError {

    TxExceedsChainLimit() : SdkError("") {}
    TxExceedsChainLimit(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 169;
    }
};

/**
 * A payment, or its reference, that this wallet has already paid or is paying: built only once the person has confirmed it. The
 * operations that say so, all of which are handed back (OPL-0010, 8).
 */
struct PayIdPaid: SdkError {

    PayIdPaid() : SdkError("") {}
    PayIdPaid(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 170;
    }
};

/**
 * The PQZ key a registration carries belongs to another UA, this one (`0x` hex): another kind of the same seed, account and index
 * among them. The way out is another account index (spec §7; CTR-UA-0016).
 */
struct RegistrationPqzKeyInUse: SdkError {

    RegistrationPqzKeyInUse() : SdkError("") {}
    RegistrationPqzKeyInUse(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 171;
    }
};

/**
 * The token's own name (SAU-0004): the second auditor has no key where the token reads one, and which one is missing (SAU-0027).
 */
struct SecondAuditorKeyMissing: SdkError {

    SecondAuditorKeyMissing() : SdkError("") {}
    SecondAuditorKeyMissing(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 172;
    }
};

/**
 * The token's own name (SAU-0004): the second auditor, this UA (`0x` hex), is a party of the payment.
 */
struct SecondAuditorAsParty: SdkError {

    SecondAuditorAsParty() : SdkError("") {}
    SecondAuditorAsParty(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 173;
    }
};

/**
 * A payment with a hidden fee above a limit of the connected chain that the same payment with a public fee is under: refused,
 * never replaced, before anything is drawn or signed (SAU-0070).
 */
struct HiddenFeeUnfit: SdkError {

    HiddenFeeUnfit() : SdkError("") {}
    HiddenFeeUnfit(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 174;
    }
};

/**
 * The token's own name (SAU-0022): more payees than it takes in one payment with both auditors, by its view and no other list. A
 * larger payment is several payments, each with a signature, a proof and a landing of its own; the SDK splits none.
 */
struct SecondAuditorPayeesOverCap: SdkError {

    SecondAuditorPayeesOverCap() : SdkError("") {}
    SecondAuditorPayeesOverCap(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 175;
    }
};

/**
 * The token's own name: a form of a payment with a second auditor that this token does not take (SAU-0030, SAU-0070): several payees
 * on a token with the sealed opening, a number of payees no proof is made for, a token of the other proof system.
 */
struct OpUnsupported: SdkError {

    OpUnsupported() : SdkError("") {}
    OpUnsupported(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 176;
    }
};

/**
 * What the operation costs is above the cost the person confirmed, on a chain whose fees follow the signed call
 * (`L1Fee::Linea`): nothing was sent. The new quote, to confirm in its turn; an operation's is also
 * [`crate::op::Op::raised_quote`]'s.
 */
struct QuoteRaised: SdkError {

    QuoteRaised() : SdkError("") {}
    QuoteRaised(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 177;
    }
};

/**
 * A taxed payment that is not built, by the names of its rule (PTX-0012).
 */
struct Tax: SdkError {

    Tax() : SdkError("") {}
    Tax(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 178;
    }
};

/**
 * A `scaas-ua` wallet error, by its own code.
 */
struct Ua: SdkError {

    Ua() : SdkError("") {}
    Ua(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 179;
    }
};

/**
 * A `scaas-rpc` error, by its own code (its text redacted by `scaas-rpc`, CLI-RPC-0011).
 */
struct Rpc: SdkError {

    Rpc() : SdkError("") {}
    Rpc(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 180;
    }
};

/**
 * A refusal of the QR format, by its own name (CLI-SDK-0043). A name the SDK has already is its own variant.
 */
struct Qr: SdkError {

    Qr() : SdkError("") {}
    Qr(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 181;
    }
};

/**
 * `PAY_ENVELOPE_NO_KEY`: the UA (`0x` hex) an envelope of the payment is for has published no payment key.
 */
struct PayEnvelopeNoKey: SdkError {

    PayEnvelopeNoKey() : SdkError("") {}
    PayEnvelopeNoKey(const std::string &what_arg) : SdkError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 182;
    }
};
} // namespace sdk_error

namespace uniffi {
struct FfiConverterStoreError;
} // namespace uniffi

/**
 * A store's failure; `Unexpected` is a foreign exception inside an app's implementation.
 */
struct StoreError: std::runtime_error {
    friend uniffi::FfiConverterStoreError;

    StoreError() : std::runtime_error("") {}
    StoreError(const std::string &what_arg) : std::runtime_error(what_arg) {}

    virtual ~StoreError() = default;

    virtual void throw_underlying() {
        throw *this;
    }

    

protected:
    virtual int32_t get_variant_idx() const {
        return 0;
    };
};
/**
 * Contains variants of StoreError
 */
namespace store_error {

/**
 * `put_if`: the stored revision is not the expected one
 */
struct Conflict: StoreError {

    Conflict() : StoreError("") {}
    Conflict(const std::string &what_arg) : StoreError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 1;
    }
};

struct Io: StoreError {

    Io() : StoreError("") {}
    Io(const std::string &what_arg) : StoreError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 2;
    }
};

struct Unavailable: StoreError {

    Unavailable() : StoreError("") {}
    Unavailable(const std::string &what_arg) : StoreError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 3;
    }
};

struct Unexpected: StoreError {

    Unexpected() : StoreError("") {}
    Unexpected(const std::string &what_arg) : StoreError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 4;
    }
};

/**
 * user-profiles spec §7.2 "Errors" (each the `SdkError` of its name): a sealed item that does not open, or a plain item in
 * a protected profile
 */
struct VaultFormat: StoreError {

    VaultFormat() : StoreError("") {}
    VaultFormat(const std::string &what_arg) : StoreError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 5;
    }
};

struct ProfileLocked: StoreError {

    ProfileLocked() : StoreError("") {}
    ProfileLocked(const std::string &what_arg) : StoreError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 6;
    }
};

struct ProfilePassphraseRequired: StoreError {

    ProfilePassphraseRequired() : StoreError("") {}
    ProfilePassphraseRequired(const std::string &what_arg) : StoreError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 7;
    }
};

struct ProfileRollback: StoreError {

    ProfileRollback() : StoreError("") {}
    ProfileRollback(const std::string &what_arg) : StoreError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 8;
    }
};

struct ProfileDamaged: StoreError {

    ProfileDamaged() : StoreError("") {}
    ProfileDamaged(const std::string &what_arg) : StoreError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 9;
    }
};

/**
 * owner 2026-11-28 (CLI-UPR-0022's Change): a writer that waited 120 s on a re-seal; a part's manifest at 65,536 entries
 */
struct ProfileBusy: StoreError {

    ProfileBusy() : StoreError("") {}
    ProfileBusy(const std::string &what_arg) : StoreError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 10;
    }
};

struct ProfilePartFull: StoreError {

    ProfilePartFull() : StoreError("") {}
    ProfilePartFull(const std::string &what_arg) : StoreError(what_arg) {}

    void throw_underlying() override {
        throw *this;
    }

protected:
    int32_t get_variant_idx() const override {
        return 11;
    }
};
} // namespace store_error

namespace uniffi {
using ::uniffi::RustStream;
using ::uniffi::RustStreamBuffer;

RustBuffer rustbuffer_alloc(uint64_t);
RustBuffer rustbuffer_from_bytes(const ForeignBytes &);
void rustbuffer_free(RustBuffer);template <typename T> struct HandleMap {
    HandleMap() = default;

    std::shared_ptr<T> at(uint64_t handle) {
        std::lock_guard<std::mutex> guard(this->mutex);

        return this->map.at(handle);
    }

    uint64_t insert(std::shared_ptr<T> impl) {
        std::lock_guard<std::mutex> guard(this->mutex);

        return this->insert_locked(impl);
    }

    uint64_t clone(uint64_t handle) {
        std::lock_guard<std::mutex> guard(this->mutex);

        return this->insert_locked(this->map.at(handle));
    }

    void erase(uint64_t handle) {
        // We store the object here to avoid re-entrant locking
        std::shared_ptr<T> cleanup;
        {
            std::lock_guard<std::mutex> guard(this->mutex);
            auto it = this->map.find(handle);
            if (it != this->map.end()) {
                cleanup = it->second;
                this->map.erase(it);
            }
        }
    }

    private:
        HandleMap(const HandleMap<T> &) = delete;
        HandleMap(HandleMap<T> &&) = delete;

        HandleMap<T> &operator=(const HandleMap<T> &) = delete;
        HandleMap<T> &operator=(HandleMap<T> &&) = delete;

        std::mutex mutex;
        /// Rust handles are generated by leaking a raw pointer.
        /// Foreign handles are generated with a handle map that only generates odd values.
        /// * 0 is an invalid value.
        /// * The lowest bit will always be set for foreign handles and never set for Rust ones
        uint64_t cur_handle = 1;
        std::map<uint64_t, std::shared_ptr<T>> map;


        uint64_t insert_locked(std::shared_ptr<T> impl) {
            auto handle = this->cur_handle;

            this->map.insert({ handle, impl });
            this->cur_handle += 2;

            return handle;
        }
};
struct FfiConverterUInt8 {
    static uint8_t lift(uint8_t);
    static uint8_t lower(uint8_t);
    static uint8_t read(RustStream &);
    static void write(RustStream &, uint8_t);
    static uint64_t allocation_size(uint8_t);
};
struct FfiConverterUInt16 {
    static uint16_t lift(uint16_t);
    static uint16_t lower(uint16_t);
    static uint16_t read(RustStream &);
    static void write(RustStream &, uint16_t);
    static uint64_t allocation_size(uint16_t);
};
struct FfiConverterUInt32 {
    static uint32_t lift(uint32_t);
    static uint32_t lower(uint32_t);
    static uint32_t read(RustStream &);
    static void write(RustStream &, uint32_t);
    static uint64_t allocation_size(uint32_t);
};
struct FfiConverterInt32 {
    static int32_t lift(int32_t);
    static int32_t lower(int32_t);
    static int32_t read(RustStream &);
    static void write(RustStream &, int32_t);
    static uint64_t allocation_size(int32_t);
};
struct FfiConverterUInt64 {
    static uint64_t lift(uint64_t);
    static uint64_t lower(uint64_t);
    static uint64_t read(RustStream &);
    static void write(RustStream &, uint64_t);
    static uint64_t allocation_size(uint64_t);
};
struct FfiConverterInt64 {
    static int64_t lift(int64_t);
    static int64_t lower(int64_t);
    static int64_t read(RustStream &);
    static void write(RustStream &, int64_t);
    static uint64_t allocation_size(int64_t);
};
struct FfiConverterBool {
    static bool lift(uint8_t);
    static uint8_t lower(bool);
    static bool read(RustStream &);
    static void write(RustStream &, bool);
    static uint64_t allocation_size(bool);
};
struct FfiConverterString {
    static std::string lift(RustBuffer buf);
    static RustBuffer lower(const std::string &);
    static std::string read(RustStream &);
    static void write(RustStream &, const std::string &);
    static uint64_t allocation_size(const std::string &);
};

struct FfiConverterBytes {
    static std::vector<uint8_t> lift(RustBuffer);
    static RustBuffer lower(const std::vector<uint8_t> &);
    static std::vector<uint8_t> read(RustStream &);
    static void write(RustStream &, const std::vector<uint8_t> &);
    static uint64_t allocation_size(const std::vector<uint8_t> &);
};


struct FfiConverterAccount {
    static std::shared_ptr<Account> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<Account> &);
    static std::shared_ptr<Account> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<Account> &);
    static uint64_t allocation_size(const std::shared_ptr<Account> &);
private:
};


struct FfiConverterAdmin {
    static std::shared_ptr<Admin> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<Admin> &);
    static std::shared_ptr<Admin> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<Admin> &);
    static uint64_t allocation_size(const std::shared_ptr<Admin> &);
private:
};


struct FfiConverterAnonReceive {
    static std::shared_ptr<AnonReceive> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<AnonReceive> &);
    static std::shared_ptr<AnonReceive> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<AnonReceive> &);
    static uint64_t allocation_size(const std::shared_ptr<AnonReceive> &);
private:
};


struct FfiConverterCancelToken {
    static std::shared_ptr<CancelToken> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<CancelToken> &);
    static std::shared_ptr<CancelToken> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<CancelToken> &);
    static uint64_t allocation_size(const std::shared_ptr<CancelToken> &);
private:
};


struct FfiConverterConfidential {
    static std::shared_ptr<Confidential> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<Confidential> &);
    static std::shared_ptr<Confidential> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<Confidential> &);
    static uint64_t allocation_size(const std::shared_ptr<Confidential> &);
private:
};


struct FfiConverterDex {
    static std::shared_ptr<Dex> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<Dex> &);
    static std::shared_ptr<Dex> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<Dex> &);
    static uint64_t allocation_size(const std::shared_ptr<Dex> &);
private:
};


struct FfiConverterImportReview {
    static std::shared_ptr<ImportReview> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<ImportReview> &);
    static std::shared_ptr<ImportReview> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<ImportReview> &);
    static uint64_t allocation_size(const std::shared_ptr<ImportReview> &);
private:
};


struct FfiConverterOp {
    static std::shared_ptr<Op> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<Op> &);
    static std::shared_ptr<Op> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<Op> &);
    static uint64_t allocation_size(const std::shared_ptr<Op> &);
private:
};


struct FfiConverterPqzAnonLinkReview {
    static std::shared_ptr<PqzAnonLinkReview> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<PqzAnonLinkReview> &);
    static std::shared_ptr<PqzAnonLinkReview> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<PqzAnonLinkReview> &);
    static uint64_t allocation_size(const std::shared_ptr<PqzAnonLinkReview> &);
private:
};


struct FfiConverterPqzAnonTaxReview {
    static std::shared_ptr<PqzAnonTaxReview> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<PqzAnonTaxReview> &);
    static std::shared_ptr<PqzAnonTaxReview> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<PqzAnonTaxReview> &);
    static uint64_t allocation_size(const std::shared_ptr<PqzAnonTaxReview> &);
private:
};


struct FfiConverterPqzAnonViewKey {
    static std::shared_ptr<PqzAnonViewKey> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<PqzAnonViewKey> &);
    static std::shared_ptr<PqzAnonViewKey> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<PqzAnonViewKey> &);
    static uint64_t allocation_size(const std::shared_ptr<PqzAnonViewKey> &);
private:
};


struct FfiConverterPrepared {
    static std::shared_ptr<Prepared> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<Prepared> &);
    static std::shared_ptr<Prepared> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<Prepared> &);
    static uint64_t allocation_size(const std::shared_ptr<Prepared> &);
private:
};


struct FfiConverterPreparedOrder {
    static std::shared_ptr<PreparedOrder> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<PreparedOrder> &);
    static std::shared_ptr<PreparedOrder> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<PreparedOrder> &);
    static uint64_t allocation_size(const std::shared_ptr<PreparedOrder> &);
private:
};


struct FfiConverterProfileKeychain {
    static std::shared_ptr<ProfileKeychain> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<ProfileKeychain> &);
    static std::shared_ptr<ProfileKeychain> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<ProfileKeychain> &);
    static uint64_t allocation_size(const std::shared_ptr<ProfileKeychain> &);
private:
    friend struct UniffiCallbackInterfaceProfileKeychain;
    inline static HandleMap<ProfileKeychain> handle_map = {};
};


struct FfiConverterRegistryWrite {
    static std::shared_ptr<RegistryWrite> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<RegistryWrite> &);
    static std::shared_ptr<RegistryWrite> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<RegistryWrite> &);
    static uint64_t allocation_size(const std::shared_ptr<RegistryWrite> &);
private:
};


struct FfiConverterSdk {
    static std::shared_ptr<Sdk> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<Sdk> &);
    static std::shared_ptr<Sdk> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<Sdk> &);
    static uint64_t allocation_size(const std::shared_ptr<Sdk> &);
private:
};


struct FfiConverterSecretBytes {
    static std::shared_ptr<SecretBytes> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<SecretBytes> &);
    static std::shared_ptr<SecretBytes> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<SecretBytes> &);
    static uint64_t allocation_size(const std::shared_ptr<SecretBytes> &);
private:
};


struct FfiConverterSeedBackup {
    static std::shared_ptr<SeedBackup> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<SeedBackup> &);
    static std::shared_ptr<SeedBackup> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<SeedBackup> &);
    static uint64_t allocation_size(const std::shared_ptr<SeedBackup> &);
private:
};


struct FfiConverterSubscription {
    static std::shared_ptr<Subscription> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<Subscription> &);
    static std::shared_ptr<Subscription> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<Subscription> &);
    static uint64_t allocation_size(const std::shared_ptr<Subscription> &);
private:
};


struct FfiConverterSyncAuthenticator {
    static std::shared_ptr<SyncAuthenticator> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<SyncAuthenticator> &);
    static std::shared_ptr<SyncAuthenticator> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<SyncAuthenticator> &);
    static uint64_t allocation_size(const std::shared_ptr<SyncAuthenticator> &);
private:
    friend struct UniffiCallbackInterfaceSyncAuthenticator;
    inline static HandleMap<SyncAuthenticator> handle_map = {};
};


struct FfiConverterSyncStore {
    static std::shared_ptr<SyncStore> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<SyncStore> &);
    static std::shared_ptr<SyncStore> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<SyncStore> &);
    static uint64_t allocation_size(const std::shared_ptr<SyncStore> &);
private:
    friend struct UniffiCallbackInterfaceSyncStore;
    inline static HandleMap<SyncStore> handle_map = {};
};


struct FfiConverterUnsignedRegistration {
    static std::shared_ptr<UnsignedRegistration> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<UnsignedRegistration> &);
    static std::shared_ptr<UnsignedRegistration> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<UnsignedRegistration> &);
    static uint64_t allocation_size(const std::shared_ptr<UnsignedRegistration> &);
private:
};


struct FfiConverterUserProfile {
    static std::shared_ptr<UserProfile> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<UserProfile> &);
    static std::shared_ptr<UserProfile> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<UserProfile> &);
    static uint64_t allocation_size(const std::shared_ptr<UserProfile> &);
private:
};


struct FfiConverterUserProfiles {
    static std::shared_ptr<UserProfiles> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<UserProfiles> &);
    static std::shared_ptr<UserProfiles> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<UserProfiles> &);
    static uint64_t allocation_size(const std::shared_ptr<UserProfiles> &);
private:
};


struct FfiConverterVault {
    static std::shared_ptr<Vault> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<Vault> &);
    static std::shared_ptr<Vault> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<Vault> &);
    static uint64_t allocation_size(const std::shared_ptr<Vault> &);
private:
};


struct FfiConverterWallet {
    static std::shared_ptr<Wallet> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<Wallet> &);
    static std::shared_ptr<Wallet> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<Wallet> &);
    static uint64_t allocation_size(const std::shared_ptr<Wallet> &);
private:
};


struct FfiConverterZetherAnonViewKey {
    static std::shared_ptr<ZetherAnonViewKey> lift(uint64_t);
    static uint64_t lower(const std::shared_ptr<ZetherAnonViewKey> &);
    static std::shared_ptr<ZetherAnonViewKey> read(RustStream &);
    static void write(RustStream &, const std::shared_ptr<ZetherAnonViewKey> &);
    static uint64_t allocation_size(const std::shared_ptr<ZetherAnonViewKey> &);
private:
};

struct FfiConverterTypeAcceptMembership {
    static AcceptMembership lift(RustBuffer);
    static RustBuffer lower(const AcceptMembership &);
    static AcceptMembership read(RustStream &);
    static void write(RustStream &, const AcceptMembership &);
    static uint64_t allocation_size(const AcceptMembership &);
};

struct FfiConverterTypeAcceptPqzTokenKeyExposure {
    static AcceptPqzTokenKeyExposure lift(RustBuffer);
    static RustBuffer lower(const AcceptPqzTokenKeyExposure &);
    static AcceptPqzTokenKeyExposure read(RustStream &);
    static void write(RustStream &, const AcceptPqzTokenKeyExposure &);
    static uint64_t allocation_size(const AcceptPqzTokenKeyExposure &);
};

struct FfiConverterTypeAccountInfo {
    static AccountInfo lift(RustBuffer);
    static RustBuffer lower(const AccountInfo &);
    static AccountInfo read(RustStream &);
    static void write(RustStream &, const AccountInfo &);
    static uint64_t allocation_size(const AccountInfo &);
};

struct FfiConverterTypeAddNative {
    static AddNative lift(RustBuffer);
    static RustBuffer lower(const AddNative &);
    static AddNative read(RustStream &);
    static void write(RustStream &, const AddNative &);
    static uint64_t allocation_size(const AddNative &);
};

struct FfiConverterTypeAddReserve {
    static AddReserve lift(RustBuffer);
    static RustBuffer lower(const AddReserve &);
    static AddReserve read(RustStream &);
    static void write(RustStream &, const AddReserve &);
    static uint64_t allocation_size(const AddReserve &);
};

struct FfiConverterTypeAddUa {
    static AddUa lift(RustBuffer);
    static RustBuffer lower(const AddUa &);
    static AddUa read(RustStream &);
    static void write(RustStream &, const AddUa &);
    static uint64_t allocation_size(const AddUa &);
};

struct FfiConverterTypeAddWatch {
    static AddWatch lift(RustBuffer);
    static RustBuffer lower(const AddWatch &);
    static AddWatch read(RustStream &);
    static void write(RustStream &, const AddWatch &);
    static uint64_t allocation_size(const AddWatch &);
};

struct FfiConverterTypeAnonDedication {
    static AnonDedication lift(RustBuffer);
    static RustBuffer lower(const AnonDedication &);
    static AnonDedication read(RustStream &);
    static void write(RustStream &, const AnonDedication &);
    static uint64_t allocation_size(const AnonDedication &);
};

struct FfiConverterTypeAnonOwed {
    static AnonOwed lift(RustBuffer);
    static RustBuffer lower(const AnonOwed &);
    static AnonOwed read(RustStream &);
    static void write(RustStream &, const AnonOwed &);
    static uint64_t allocation_size(const AnonOwed &);
};

struct FfiConverterTypeAnonPayeeTerms {
    static AnonPayeeTerms lift(RustBuffer);
    static RustBuffer lower(const AnonPayeeTerms &);
    static AnonPayeeTerms read(RustStream &);
    static void write(RustStream &, const AnonPayeeTerms &);
    static uint64_t allocation_size(const AnonPayeeTerms &);
};

struct FfiConverterTypeAnonPaymentNotice {
    static AnonPaymentNotice lift(RustBuffer);
    static RustBuffer lower(const AnonPaymentNotice &);
    static AnonPaymentNotice read(RustStream &);
    static void write(RustStream &, const AnonPaymentNotice &);
    static uint64_t allocation_size(const AnonPaymentNotice &);
};

struct FfiConverterTypeAnonReceiveRequest {
    static AnonReceiveRequest lift(RustBuffer);
    static RustBuffer lower(const AnonReceiveRequest &);
    static AnonReceiveRequest read(RustStream &);
    static void write(RustStream &, const AnonReceiveRequest &);
    static uint64_t allocation_size(const AnonReceiveRequest &);
};

struct FfiConverterTypeAnonReceived {
    static AnonReceived lift(RustBuffer);
    static RustBuffer lower(const AnonReceived &);
    static AnonReceived read(RustStream &);
    static void write(RustStream &, const AnonReceived &);
    static uint64_t allocation_size(const AnonReceived &);
};

struct FfiConverterTypeAssertion {
    static Assertion lift(RustBuffer);
    static RustBuffer lower(const Assertion &);
    static Assertion read(RustStream &);
    static void write(RustStream &, const Assertion &);
    static uint64_t allocation_size(const Assertion &);
};

struct FfiConverterTypeAssertionRequest {
    static AssertionRequest lift(RustBuffer);
    static RustBuffer lower(const AssertionRequest &);
    static AssertionRequest read(RustStream &);
    static void write(RustStream &, const AssertionRequest &);
    static uint64_t allocation_size(const AssertionRequest &);
};

struct FfiConverterTypeAttrsArgs {
    static AttrsArgs lift(RustBuffer);
    static RustBuffer lower(const AttrsArgs &);
    static AttrsArgs read(RustStream &);
    static void write(RustStream &, const AttrsArgs &);
    static uint64_t allocation_size(const AttrsArgs &);
};

struct FfiConverterTypeAuditorConsent {
    static AuditorConsent lift(RustBuffer);
    static RustBuffer lower(const AuditorConsent &);
    static AuditorConsent read(RustStream &);
    static void write(RustStream &, const AuditorConsent &);
    static uint64_t allocation_size(const AuditorConsent &);
};

struct FfiConverterTypeAuditorListConsent {
    static AuditorListConsent lift(RustBuffer);
    static RustBuffer lower(const AuditorListConsent &);
    static AuditorListConsent read(RustStream &);
    static void write(RustStream &, const AuditorListConsent &);
    static uint64_t allocation_size(const AuditorListConsent &);
};

struct FfiConverterTypeBalances {
    static Balances lift(RustBuffer);
    static RustBuffer lower(const Balances &);
    static Balances read(RustStream &);
    static void write(RustStream &, const Balances &);
    static uint64_t allocation_size(const Balances &);
};

struct FfiConverterTypeBindingConfig {
    static BindingConfig lift(RustBuffer);
    static RustBuffer lower(const BindingConfig &);
    static BindingConfig read(RustStream &);
    static void write(RustStream &, const BindingConfig &);
    static uint64_t allocation_size(const BindingConfig &);
};

struct FfiConverterTypeBlsMultiPart {
    static BlsMultiPart lift(RustBuffer);
    static RustBuffer lower(const BlsMultiPart &);
    static BlsMultiPart read(RustStream &);
    static void write(RustStream &, const BlsMultiPart &);
    static uint64_t allocation_size(const BlsMultiPart &);
};

struct FfiConverterTypeBurn {
    static Burn lift(RustBuffer);
    static RustBuffer lower(const Burn &);
    static Burn read(RustStream &);
    static void write(RustStream &, const Burn &);
    static uint64_t allocation_size(const Burn &);
};

struct FfiConverterTypeCancelAll {
    static CancelAll lift(RustBuffer);
    static RustBuffer lower(const CancelAll &);
    static CancelAll read(RustStream &);
    static void write(RustStream &, const CancelAll &);
    static uint64_t allocation_size(const CancelAll &);
};

struct FfiConverterTypeCancelNonce {
    static CancelNonce lift(RustBuffer);
    static RustBuffer lower(const CancelNonce &);
    static CancelNonce read(RustStream &);
    static void write(RustStream &, const CancelNonce &);
    static uint64_t allocation_size(const CancelNonce &);
};

struct FfiConverterTypeCancelOrder {
    static CancelOrder lift(RustBuffer);
    static RustBuffer lower(const CancelOrder &);
    static CancelOrder read(RustStream &);
    static void write(RustStream &, const CancelOrder &);
    static uint64_t allocation_size(const CancelOrder &);
};

struct FfiConverterTypeCancelWrapOrder {
    static CancelWrapOrder lift(RustBuffer);
    static RustBuffer lower(const CancelWrapOrder &);
    static CancelWrapOrder read(RustStream &);
    static void write(RustStream &, const CancelWrapOrder &);
    static uint64_t allocation_size(const CancelWrapOrder &);
};

struct FfiConverterTypeCaps {
    static Caps lift(RustBuffer);
    static RustBuffer lower(const Caps &);
    static Caps read(RustStream &);
    static void write(RustStream &, const Caps &);
    static uint64_t allocation_size(const Caps &);
};

struct FfiConverterTypeCarriedInvoice {
    static CarriedInvoice lift(RustBuffer);
    static RustBuffer lower(const CarriedInvoice &);
    static CarriedInvoice read(RustStream &);
    static void write(RustStream &, const CarriedInvoice &);
    static uint64_t allocation_size(const CarriedInvoice &);
};

struct FfiConverterTypeChainProfile {
    static ChainProfile lift(RustBuffer);
    static RustBuffer lower(const ChainProfile &);
    static ChainProfile read(RustStream &);
    static void write(RustStream &, const ChainProfile &);
    static uint64_t allocation_size(const ChainProfile &);
};

struct FfiConverterTypeChainSettings {
    static ChainSettings lift(RustBuffer);
    static RustBuffer lower(const ChainSettings &);
    static ChainSettings read(RustStream &);
    static void write(RustStream &, const ChainSettings &);
    static uint64_t allocation_size(const ChainSettings &);
};

struct FfiConverterTypeCheckedInvoice {
    static CheckedInvoice lift(RustBuffer);
    static RustBuffer lower(const CheckedInvoice &);
    static CheckedInvoice read(RustStream &);
    static void write(RustStream &, const CheckedInvoice &);
    static uint64_t allocation_size(const CheckedInvoice &);
};

struct FfiConverterTypeConfirmDeleteProfile {
    static ConfirmDeleteProfile lift(RustBuffer);
    static RustBuffer lower(const ConfirmDeleteProfile &);
    static ConfirmDeleteProfile read(RustStream &);
    static void write(RustStream &, const ConfirmDeleteProfile &);
    static uint64_t allocation_size(const ConfirmDeleteProfile &);
};

struct FfiConverterTypeConfirmExportProfile {
    static ConfirmExportProfile lift(RustBuffer);
    static RustBuffer lower(const ConfirmExportProfile &);
    static ConfirmExportProfile read(RustStream &);
    static void write(RustStream &, const ConfirmExportProfile &);
    static uint64_t allocation_size(const ConfirmExportProfile &);
};

struct FfiConverterTypeConfirmImportedResign {
    static ConfirmImportedResign lift(RustBuffer);
    static RustBuffer lower(const ConfirmImportedResign &);
    static ConfirmImportedResign read(RustStream &);
    static void write(RustStream &, const ConfirmImportedResign &);
    static uint64_t allocation_size(const ConfirmImportedResign &);
};

struct FfiConverterTypeConfirmMigratedSeeds {
    static ConfirmMigratedSeeds lift(RustBuffer);
    static RustBuffer lower(const ConfirmMigratedSeeds &);
    static ConfirmMigratedSeeds read(RustStream &);
    static void write(RustStream &, const ConfirmMigratedSeeds &);
    static uint64_t allocation_size(const ConfirmMigratedSeeds &);
};

struct FfiConverterTypeConfirmPayerLink {
    static ConfirmPayerLink lift(RustBuffer);
    static RustBuffer lower(const ConfirmPayerLink &);
    static ConfirmPayerLink read(RustStream &);
    static void write(RustStream &, const ConfirmPayerLink &);
    static uint64_t allocation_size(const ConfirmPayerLink &);
};

struct FfiConverterTypeConfirmRemove {
    static ConfirmRemove lift(RustBuffer);
    static RustBuffer lower(const ConfirmRemove &);
    static ConfirmRemove read(RustStream &);
    static void write(RustStream &, const ConfirmRemove &);
    static uint64_t allocation_size(const ConfirmRemove &);
};

struct FfiConverterTypeConfirmRemoveUnbacked {
    static ConfirmRemoveUnbacked lift(RustBuffer);
    static RustBuffer lower(const ConfirmRemoveUnbacked &);
    static ConfirmRemoveUnbacked read(RustStream &);
    static void write(RustStream &, const ConfirmRemoveUnbacked &);
    static uint64_t allocation_size(const ConfirmRemoveUnbacked &);
};

struct FfiConverterTypeCreate3Preview {
    static Create3Preview lift(RustBuffer);
    static RustBuffer lower(const Create3Preview &);
    static Create3Preview read(RustStream &);
    static void write(RustStream &, const Create3Preview &);
    static uint64_t allocation_size(const Create3Preview &);
};

struct FfiConverterTypeCreatePasskeyKey {
    static CreatePasskeyKey lift(RustBuffer);
    static RustBuffer lower(const CreatePasskeyKey &);
    static CreatePasskeyKey read(RustStream &);
    static void write(RustStream &, const CreatePasskeyKey &);
    static uint64_t allocation_size(const CreatePasskeyKey &);
};

struct FfiConverterTypeCreatePublicWraps {
    static CreatePublicWraps lift(RustBuffer);
    static RustBuffer lower(const CreatePublicWraps &);
    static CreatePublicWraps read(RustStream &);
    static void write(RustStream &, const CreatePublicWraps &);
    static uint64_t allocation_size(const CreatePublicWraps &);
};

struct FfiConverterTypeCreateSeKey {
    static CreateSeKey lift(RustBuffer);
    static RustBuffer lower(const CreateSeKey &);
    static CreateSeKey read(RustStream &);
    static void write(RustStream &, const CreateSeKey &);
    static uint64_t allocation_size(const CreateSeKey &);
};

struct FfiConverterTypeCredentialRef {
    static CredentialRef lift(RustBuffer);
    static RustBuffer lower(const CredentialRef &);
    static CredentialRef read(RustStream &);
    static void write(RustStream &, const CredentialRef &);
    static uint64_t allocation_size(const CredentialRef &);
};

struct FfiConverterTypeCursor {
    static Cursor lift(RustBuffer);
    static RustBuffer lower(const Cursor &);
    static Cursor read(RustStream &);
    static void write(RustStream &, const Cursor &);
    static uint64_t allocation_size(const Cursor &);
};

struct FfiConverterTypeDelegateRevoke {
    static DelegateRevoke lift(RustBuffer);
    static RustBuffer lower(const DelegateRevoke &);
    static DelegateRevoke read(RustStream &);
    static void write(RustStream &, const DelegateRevoke &);
    static uint64_t allocation_size(const DelegateRevoke &);
};

struct FfiConverterTypeDeletePreview {
    static DeletePreview lift(RustBuffer);
    static RustBuffer lower(const DeletePreview &);
    static DeletePreview read(RustStream &);
    static void write(RustStream &, const DeletePreview &);
    static uint64_t allocation_size(const DeletePreview &);
};

struct FfiConverterTypeDeriveChild {
    static DeriveChild lift(RustBuffer);
    static RustBuffer lower(const DeriveChild &);
    static DeriveChild read(RustStream &);
    static void write(RustStream &, const DeriveChild &);
    static uint64_t allocation_size(const DeriveChild &);
};

struct FfiConverterTypeDeriveFromKey {
    static DeriveFromKey lift(RustBuffer);
    static RustBuffer lower(const DeriveFromKey &);
    static DeriveFromKey read(RustStream &);
    static void write(RustStream &, const DeriveFromKey &);
    static uint64_t allocation_size(const DeriveFromKey &);
};

struct FfiConverterTypeDeriveFromSignature {
    static DeriveFromSignature lift(RustBuffer);
    static RustBuffer lower(const DeriveFromSignature &);
    static DeriveFromSignature read(RustStream &);
    static void write(RustStream &, const DeriveFromSignature &);
    static uint64_t allocation_size(const DeriveFromSignature &);
};

struct FfiConverterTypeEndpoint {
    static Endpoint lift(RustBuffer);
    static RustBuffer lower(const Endpoint &);
    static Endpoint read(RustStream &);
    static void write(RustStream &, const Endpoint &);
    static uint64_t allocation_size(const Endpoint &);
};

struct FfiConverterTypeEndpointConfig {
    static EndpointConfig lift(RustBuffer);
    static RustBuffer lower(const EndpointConfig &);
    static EndpointConfig read(RustStream &);
    static void write(RustStream &, const EndpointConfig &);
    static uint64_t allocation_size(const EndpointConfig &);
};

struct FfiConverterTypeEnvelope {
    static Envelope lift(RustBuffer);
    static RustBuffer lower(const Envelope &);
    static Envelope read(RustStream &);
    static void write(RustStream &, const Envelope &);
    static uint64_t allocation_size(const Envelope &);
};

struct FfiConverterTypeExecute {
    static Execute lift(RustBuffer);
    static RustBuffer lower(const Execute &);
    static Execute read(RustStream &);
    static void write(RustStream &, const Execute &);
    static uint64_t allocation_size(const Execute &);
};

struct FfiConverterTypeFreezeRecord {
    static FreezeRecord lift(RustBuffer);
    static RustBuffer lower(const FreezeRecord &);
    static FreezeRecord read(RustStream &);
    static void write(RustStream &, const FreezeRecord &);
    static uint64_t allocation_size(const FreezeRecord &);
};

struct FfiConverterTypeGasBase {
    static GasBase lift(RustBuffer);
    static RustBuffer lower(const GasBase &);
    static GasBase read(RustStream &);
    static void write(RustStream &, const GasBase &);
    static uint64_t allocation_size(const GasBase &);
};

struct FfiConverterTypeGasLine {
    static GasLine lift(RustBuffer);
    static RustBuffer lower(const GasLine &);
    static GasLine read(RustStream &);
    static void write(RustStream &, const GasLine &);
    static uint64_t allocation_size(const GasLine &);
};

struct FfiConverterTypeGasPerByte {
    static GasPerByte lift(RustBuffer);
    static RustBuffer lower(const GasPerByte &);
    static GasPerByte read(RustStream &);
    static void write(RustStream &, const GasPerByte &);
    static uint64_t allocation_size(const GasPerByte &);
};

struct FfiConverterTypeGasPerItem {
    static GasPerItem lift(RustBuffer);
    static RustBuffer lower(const GasPerItem &);
    static GasPerItem read(RustStream &);
    static void write(RustStream &, const GasPerItem &);
    static uint64_t allocation_size(const GasPerItem &);
};

struct FfiConverterTypeGasRows {
    static GasRows lift(RustBuffer);
    static RustBuffer lower(const GasRows &);
    static GasRows read(RustStream &);
    static void write(RustStream &, const GasRows &);
    static uint64_t allocation_size(const GasRows &);
};

struct FfiConverterTypeGasSources {
    static GasSources lift(RustBuffer);
    static RustBuffer lower(const GasSources &);
    static GasSources read(RustStream &);
    static void write(RustStream &, const GasSources &);
    static uint64_t allocation_size(const GasSources &);
};

struct FfiConverterTypeGasTable {
    static GasTable lift(RustBuffer);
    static RustBuffer lower(const GasTable &);
    static GasTable read(RustStream &);
    static void write(RustStream &, const GasTable &);
    static uint64_t allocation_size(const GasTable &);
};

struct FfiConverterTypeGasVerify {
    static GasVerify lift(RustBuffer);
    static RustBuffer lower(const GasVerify &);
    static GasVerify read(RustStream &);
    static void write(RustStream &, const GasVerify &);
    static uint64_t allocation_size(const GasVerify &);
};

struct FfiConverterTypeGenerate {
    static Generate lift(RustBuffer);
    static RustBuffer lower(const Generate &);
    static Generate read(RustStream &);
    static void write(RustStream &, const Generate &);
    static uint64_t allocation_size(const Generate &);
};

struct FfiConverterTypeHiddenFeeFit {
    static HiddenFeeFit lift(RustBuffer);
    static RustBuffer lower(const HiddenFeeFit &);
    static HiddenFeeFit read(RustStream &);
    static void write(RustStream &, const HiddenFeeFit &);
    static uint64_t allocation_size(const HiddenFeeFit &);
};

struct FfiConverterTypeHiddenMatch {
    static HiddenMatch lift(RustBuffer);
    static RustBuffer lower(const HiddenMatch &);
    static HiddenMatch read(RustStream &);
    static void write(RustStream &, const HiddenMatch &);
    static uint64_t allocation_size(const HiddenMatch &);
};

struct FfiConverterTypeHistoryItem {
    static HistoryItem lift(RustBuffer);
    static RustBuffer lower(const HistoryItem &);
    static HistoryItem read(RustStream &);
    static void write(RustStream &, const HistoryItem &);
    static uint64_t allocation_size(const HistoryItem &);
};

struct FfiConverterTypeHistoryPage {
    static HistoryPage lift(RustBuffer);
    static RustBuffer lower(const HistoryPage &);
    static HistoryPage read(RustStream &);
    static void write(RustStream &, const HistoryPage &);
    static uint64_t allocation_size(const HistoryPage &);
};

struct FfiConverterTypeImportChoices {
    static ImportChoices lift(RustBuffer);
    static RustBuffer lower(const ImportChoices &);
    static ImportChoices read(RustStream &);
    static void write(RustStream &, const ImportChoices &);
    static uint64_t allocation_size(const ImportChoices &);
};

struct FfiConverterTypeImportExpect {
    static ImportExpect lift(RustBuffer);
    static RustBuffer lower(const ImportExpect &);
    static ImportExpect read(RustStream &);
    static void write(RustStream &, const ImportExpect &);
    static uint64_t allocation_size(const ImportExpect &);
};

struct FfiConverterTypeImportKey {
    static ImportKey lift(RustBuffer);
    static RustBuffer lower(const ImportKey &);
    static ImportKey read(RustStream &);
    static void write(RustStream &, const ImportKey &);
    static uint64_t allocation_size(const ImportKey &);
};

struct FfiConverterTypeImportWords {
    static ImportWords lift(RustBuffer);
    static RustBuffer lower(const ImportWords &);
    static ImportWords read(RustStream &);
    static void write(RustStream &, const ImportWords &);
    static uint64_t allocation_size(const ImportWords &);
};

struct FfiConverterTypeImportedKey {
    static ImportedKey lift(RustBuffer);
    static RustBuffer lower(const ImportedKey &);
    static ImportedKey read(RustStream &);
    static void write(RustStream &, const ImportedKey &);
    static uint64_t allocation_size(const ImportedKey &);
};

struct FfiConverterTypeInvoiceCarried {
    static InvoiceCarried lift(RustBuffer);
    static RustBuffer lower(const InvoiceCarried &);
    static InvoiceCarried read(RustStream &);
    static void write(RustStream &, const InvoiceCarried &);
    static uint64_t allocation_size(const InvoiceCarried &);
};

struct FfiConverterTypeInvoiceChoice {
    static InvoiceChoice lift(RustBuffer);
    static RustBuffer lower(const InvoiceChoice &);
    static InvoiceChoice read(RustStream &);
    static void write(RustStream &, const InvoiceChoice &);
    static uint64_t allocation_size(const InvoiceChoice &);
};

struct FfiConverterTypeInvoiceOffer {
    static InvoiceOffer lift(RustBuffer);
    static RustBuffer lower(const InvoiceOffer &);
    static InvoiceOffer read(RustStream &);
    static void write(RustStream &, const InvoiceOffer &);
    static uint64_t allocation_size(const InvoiceOffer &);
};

struct FfiConverterTypeInvoicePayment {
    static InvoicePayment lift(RustBuffer);
    static RustBuffer lower(const InvoicePayment &);
    static InvoicePayment read(RustStream &);
    static void write(RustStream &, const InvoicePayment &);
    static uint64_t allocation_size(const InvoicePayment &);
};

struct FfiConverterTypeInvoiceReference {
    static InvoiceReference lift(RustBuffer);
    static RustBuffer lower(const InvoiceReference &);
    static InvoiceReference read(RustStream &);
    static void write(RustStream &, const InvoiceReference &);
    static uint64_t allocation_size(const InvoiceReference &);
};

struct FfiConverterTypeInvoiceSigned {
    static InvoiceSigned lift(RustBuffer);
    static RustBuffer lower(const InvoiceSigned &);
    static InvoiceSigned read(RustStream &);
    static void write(RustStream &, const InvoiceSigned &);
    static uint64_t allocation_size(const InvoiceSigned &);
};

struct FfiConverterTypeInvoiceToken {
    static InvoiceToken lift(RustBuffer);
    static RustBuffer lower(const InvoiceToken &);
    static InvoiceToken read(RustStream &);
    static void write(RustStream &, const InvoiceToken &);
    static uint64_t allocation_size(const InvoiceToken &);
};

struct FfiConverterTypeIssuedInvoice {
    static IssuedInvoice lift(RustBuffer);
    static RustBuffer lower(const IssuedInvoice &);
    static IssuedInvoice read(RustStream &);
    static void write(RustStream &, const IssuedInvoice &);
    static uint64_t allocation_size(const IssuedInvoice &);
};

struct FfiConverterTypeKdfParams {
    static KdfParams lift(RustBuffer);
    static RustBuffer lower(const KdfParams &);
    static KdfParams read(RustStream &);
    static void write(RustStream &, const KdfParams &);
    static uint64_t allocation_size(const KdfParams &);
};

struct FfiConverterTypeKemArgs {
    static KemArgs lift(RustBuffer);
    static RustBuffer lower(const KemArgs &);
    static KemArgs read(RustStream &);
    static void write(RustStream &, const KemArgs &);
    static uint64_t allocation_size(const KemArgs &);
};

struct FfiConverterTypeKemRecord {
    static KemRecord lift(RustBuffer);
    static RustBuffer lower(const KemRecord &);
    static KemRecord read(RustStream &);
    static void write(RustStream &, const KemRecord &);
    static uint64_t allocation_size(const KemRecord &);
};

struct FfiConverterTypeKeyPolicy {
    static KeyPolicy lift(RustBuffer);
    static RustBuffer lower(const KeyPolicy &);
    static KeyPolicy read(RustStream &);
    static void write(RustStream &, const KeyPolicy &);
    static uint64_t allocation_size(const KeyPolicy &);
};

struct FfiConverterTypeLegRecord {
    static LegRecord lift(RustBuffer);
    static RustBuffer lower(const LegRecord &);
    static LegRecord read(RustStream &);
    static void write(RustStream &, const LegRecord &);
    static uint64_t allocation_size(const LegRecord &);
};

struct FfiConverterTypeLimits {
    static Limits lift(RustBuffer);
    static RustBuffer lower(const Limits &);
    static Limits read(RustStream &);
    static void write(RustStream &, const Limits &);
    static uint64_t allocation_size(const Limits &);
};

struct FfiConverterTypeLiquidityOrder {
    static LiquidityOrder lift(RustBuffer);
    static RustBuffer lower(const LiquidityOrder &);
    static LiquidityOrder read(RustStream &);
    static void write(RustStream &, const LiquidityOrder &);
    static uint64_t allocation_size(const LiquidityOrder &);
};

struct FfiConverterTypeLiquidityToken {
    static LiquidityToken lift(RustBuffer);
    static RustBuffer lower(const LiquidityToken &);
    static LiquidityToken read(RustStream &);
    static void write(RustStream &, const LiquidityToken &);
    static uint64_t allocation_size(const LiquidityToken &);
};

struct FfiConverterTypeListedDex {
    static ListedDex lift(RustBuffer);
    static RustBuffer lower(const ListedDex &);
    static ListedDex read(RustStream &);
    static void write(RustStream &, const ListedDex &);
    static uint64_t allocation_size(const ListedDex &);
};

struct FfiConverterTypeListedToken {
    static ListedToken lift(RustBuffer);
    static RustBuffer lower(const ListedToken &);
    static ListedToken read(RustStream &);
    static void write(RustStream &, const ListedToken &);
    static uint64_t allocation_size(const ListedToken &);
};

struct FfiConverterTypeMemoryProtection {
    static MemoryProtection lift(RustBuffer);
    static RustBuffer lower(const MemoryProtection &);
    static MemoryProtection read(RustStream &);
    static void write(RustStream &, const MemoryProtection &);
    static uint64_t allocation_size(const MemoryProtection &);
};

struct FfiConverterTypeMigratedSeeds {
    static MigratedSeeds lift(RustBuffer);
    static RustBuffer lower(const MigratedSeeds &);
    static MigratedSeeds read(RustStream &);
    static void write(RustStream &, const MigratedSeeds &);
    static uint64_t allocation_size(const MigratedSeeds &);
};

struct FfiConverterTypeMsigLeafValue {
    static MsigLeafValue lift(RustBuffer);
    static RustBuffer lower(const MsigLeafValue &);
    static MsigLeafValue read(RustStream &);
    static void write(RustStream &, const MsigLeafValue &);
    static uint64_t allocation_size(const MsigLeafValue &);
};

struct FfiConverterTypeMsigMemberArgs {
    static MsigMemberArgs lift(RustBuffer);
    static RustBuffer lower(const MsigMemberArgs &);
    static MsigMemberArgs read(RustStream &);
    static void write(RustStream &, const MsigMemberArgs &);
    static uint64_t allocation_size(const MsigMemberArgs &);
};

struct FfiConverterTypeMsigRegister {
    static MsigRegister lift(RustBuffer);
    static RustBuffer lower(const MsigRegister &);
    static MsigRegister read(RustStream &);
    static void write(RustStream &, const MsigRegister &);
    static uint64_t allocation_size(const MsigRegister &);
};

struct FfiConverterTypeMsigSlotState {
    static MsigSlotState lift(RustBuffer);
    static RustBuffer lower(const MsigSlotState &);
    static MsigSlotState read(RustStream &);
    static void write(RustStream &, const MsigSlotState &);
    static uint64_t allocation_size(const MsigSlotState &);
};

struct FfiConverterTypeMsigState {
    static MsigState lift(RustBuffer);
    static RustBuffer lower(const MsigState &);
    static MsigState read(RustStream &);
    static void write(RustStream &, const MsigState &);
    static uint64_t allocation_size(const MsigState &);
};

struct FfiConverterTypeMsigStructureArgs {
    static MsigStructureArgs lift(RustBuffer);
    static RustBuffer lower(const MsigStructureArgs &);
    static MsigStructureArgs read(RustStream &);
    static void write(RustStream &, const MsigStructureArgs &);
    static uint64_t allocation_size(const MsigStructureArgs &);
};

struct FfiConverterTypeMsigUpdatePlan {
    static MsigUpdatePlan lift(RustBuffer);
    static RustBuffer lower(const MsigUpdatePlan &);
    static MsigUpdatePlan read(RustStream &);
    static void write(RustStream &, const MsigUpdatePlan &);
    static uint64_t allocation_size(const MsigUpdatePlan &);
};

struct FfiConverterTypeNativeAddress {
    static NativeAddress lift(RustBuffer);
    static RustBuffer lower(const NativeAddress &);
    static NativeAddress read(RustStream &);
    static void write(RustStream &, const NativeAddress &);
    static uint64_t allocation_size(const NativeAddress &);
};

struct FfiConverterTypeNativeCap {
    static NativeCap lift(RustBuffer);
    static RustBuffer lower(const NativeCap &);
    static NativeCap read(RustStream &);
    static void write(RustStream &, const NativeCap &);
    static uint64_t allocation_size(const NativeCap &);
};

struct FfiConverterTypeNativeKeyRef {
    static NativeKeyRef lift(RustBuffer);
    static RustBuffer lower(const NativeKeyRef &);
    static NativeKeyRef read(RustStream &);
    static void write(RustStream &, const NativeKeyRef &);
    static uint64_t allocation_size(const NativeKeyRef &);
};

struct FfiConverterTypeNativeQuote {
    static NativeQuote lift(RustBuffer);
    static RustBuffer lower(const NativeQuote &);
    static NativeQuote read(RustStream &);
    static void write(RustStream &, const NativeQuote &);
    static uint64_t allocation_size(const NativeQuote &);
};

struct FfiConverterTypeNativeSend {
    static NativeSend lift(RustBuffer);
    static RustBuffer lower(const NativeSend &);
    static NativeSend read(RustStream &);
    static void write(RustStream &, const NativeSend &);
    static uint64_t allocation_size(const NativeSend &);
};

struct FfiConverterTypeNewSeed {
    static NewSeed lift(RustBuffer);
    static RustBuffer lower(const NewSeed &);
    static NewSeed read(RustStream &);
    static void write(RustStream &, const NewSeed &);
    static uint64_t allocation_size(const NewSeed &);
};

struct FfiConverterTypeOpItem {
    static OpItem lift(RustBuffer);
    static RustBuffer lower(const OpItem &);
    static OpItem read(RustStream &);
    static void write(RustStream &, const OpItem &);
    static uint64_t allocation_size(const OpItem &);
};

struct FfiConverterTypeOrderRecord {
    static OrderRecord lift(RustBuffer);
    static RustBuffer lower(const OrderRecord &);
    static OrderRecord read(RustStream &);
    static void write(RustStream &, const OrderRecord &);
    static uint64_t allocation_size(const OrderRecord &);
};

struct FfiConverterTypeOrderTerms {
    static OrderTerms lift(RustBuffer);
    static RustBuffer lower(const OrderTerms &);
    static OrderTerms read(RustStream &);
    static void write(RustStream &, const OrderTerms &);
    static uint64_t allocation_size(const OrderTerms &);
};

struct FfiConverterTypeOwnerRelay {
    static OwnerRelay lift(RustBuffer);
    static RustBuffer lower(const OwnerRelay &);
    static OwnerRelay read(RustStream &);
    static void write(RustStream &, const OwnerRelay &);
    static uint64_t allocation_size(const OwnerRelay &);
};

struct FfiConverterTypePasskeyCreated {
    static PasskeyCreated lift(RustBuffer);
    static RustBuffer lower(const PasskeyCreated &);
    static PasskeyCreated read(RustStream &);
    static void write(RustStream &, const PasskeyCreated &);
    static uint64_t allocation_size(const PasskeyCreated &);
};

struct FfiConverterTypePauseRecord {
    static PauseRecord lift(RustBuffer);
    static RustBuffer lower(const PauseRecord &);
    static PauseRecord read(RustStream &);
    static void write(RustStream &, const PauseRecord &);
    static uint64_t allocation_size(const PauseRecord &);
};

struct FfiConverterTypePay {
    static Pay lift(RustBuffer);
    static RustBuffer lower(const Pay &);
    static Pay read(RustStream &);
    static void write(RustStream &, const Pay &);
    static uint64_t allocation_size(const Pay &);
};

struct FfiConverterTypePayMeta {
    static PayMeta lift(RustBuffer);
    static RustBuffer lower(const PayMeta &);
    static PayMeta read(RustStream &);
    static void write(RustStream &, const PayMeta &);
    static uint64_t allocation_size(const PayMeta &);
};

struct FfiConverterTypePayUnderMandate {
    static PayUnderMandate lift(RustBuffer);
    static RustBuffer lower(const PayUnderMandate &);
    static PayUnderMandate read(RustStream &);
    static void write(RustStream &, const PayUnderMandate &);
    static uint64_t allocation_size(const PayUnderMandate &);
};

struct FfiConverterTypePayWithTax {
    static PayWithTax lift(RustBuffer);
    static RustBuffer lower(const PayWithTax &);
    static PayWithTax read(RustStream &);
    static void write(RustStream &, const PayWithTax &);
    static uint64_t allocation_size(const PayWithTax &);
};

struct FfiConverterTypePayeeFee {
    static PayeeFee lift(RustBuffer);
    static RustBuffer lower(const PayeeFee &);
    static PayeeFee read(RustStream &);
    static void write(RustStream &, const PayeeFee &);
    static uint64_t allocation_size(const PayeeFee &);
};

struct FfiConverterTypePayeesOverCap {
    static PayeesOverCap lift(RustBuffer);
    static RustBuffer lower(const PayeesOverCap &);
    static PayeesOverCap read(RustStream &);
    static void write(RustStream &, const PayeesOverCap &);
    static uint64_t allocation_size(const PayeesOverCap &);
};

struct FfiConverterTypePayerAuth {
    static PayerAuth lift(RustBuffer);
    static RustBuffer lower(const PayerAuth &);
    static PayerAuth read(RustStream &);
    static void write(RustStream &, const PayerAuth &);
    static uint64_t allocation_size(const PayerAuth &);
};

struct FfiConverterTypePayment {
    static Payment lift(RustBuffer);
    static RustBuffer lower(const Payment &);
    static Payment read(RustStream &);
    static void write(RustStream &, const Payment &);
    static uint64_t allocation_size(const Payment &);
};

struct FfiConverterTypePaymentKemAttrs {
    static PaymentKemAttrs lift(RustBuffer);
    static RustBuffer lower(const PaymentKemAttrs &);
    static PaymentKemAttrs read(RustStream &);
    static void write(RustStream &, const PaymentKemAttrs &);
    static uint64_t allocation_size(const PaymentKemAttrs &);
};

struct FfiConverterTypePositionReader {
    static PositionReader lift(RustBuffer);
    static RustBuffer lower(const PositionReader &);
    static PositionReader read(RustStream &);
    static void write(RustStream &, const PositionReader &);
    static uint64_t allocation_size(const PositionReader &);
};

struct FfiConverterTypePqzAccountOp {
    static PqzAccountOp lift(RustBuffer);
    static RustBuffer lower(const PqzAccountOp &);
    static PqzAccountOp read(RustStream &);
    static void write(RustStream &, const PqzAccountOp &);
    static uint64_t allocation_size(const PqzAccountOp &);
};

struct FfiConverterTypePqzAnonAskedSigner {
    static PqzAnonAskedSigner lift(RustBuffer);
    static RustBuffer lower(const PqzAnonAskedSigner &);
    static PqzAnonAskedSigner read(RustStream &);
    static void write(RustStream &, const PqzAnonAskedSigner &);
    static uint64_t allocation_size(const PqzAnonAskedSigner &);
};

struct FfiConverterTypePqzAnonAspLists {
    static PqzAnonAspLists lift(RustBuffer);
    static RustBuffer lower(const PqzAnonAspLists &);
    static PqzAnonAspLists read(RustStream &);
    static void write(RustStream &, const PqzAnonAspLists &);
    static uint64_t allocation_size(const PqzAnonAspLists &);
};

struct FfiConverterTypePqzAnonAttempt {
    static PqzAnonAttempt lift(RustBuffer);
    static RustBuffer lower(const PqzAnonAttempt &);
    static PqzAnonAttempt read(RustStream &);
    static void write(RustStream &, const PqzAnonAttempt &);
    static uint64_t allocation_size(const PqzAnonAttempt &);
};

struct FfiConverterTypePqzAnonAudit {
    static PqzAnonAudit lift(RustBuffer);
    static RustBuffer lower(const PqzAnonAudit &);
    static PqzAnonAudit read(RustStream &);
    static void write(RustStream &, const PqzAnonAudit &);
    static uint64_t allocation_size(const PqzAnonAudit &);
};

struct FfiConverterTypePqzAnonAuditDeposit {
    static PqzAnonAuditDeposit lift(RustBuffer);
    static RustBuffer lower(const PqzAnonAuditDeposit &);
    static PqzAnonAuditDeposit read(RustStream &);
    static void write(RustStream &, const PqzAnonAuditDeposit &);
    static uint64_t allocation_size(const PqzAnonAuditDeposit &);
};

struct FfiConverterTypePqzAnonAuditRequest {
    static PqzAnonAuditRequest lift(RustBuffer);
    static RustBuffer lower(const PqzAnonAuditRequest &);
    static PqzAnonAuditRequest read(RustStream &);
    static void write(RustStream &, const PqzAnonAuditRequest &);
    static uint64_t allocation_size(const PqzAnonAuditRequest &);
};

struct FfiConverterTypePqzAnonAuditSpend {
    static PqzAnonAuditSpend lift(RustBuffer);
    static RustBuffer lower(const PqzAnonAuditSpend &);
    static PqzAnonAuditSpend read(RustStream &);
    static void write(RustStream &, const PqzAnonAuditSpend &);
    static uint64_t allocation_size(const PqzAnonAuditSpend &);
};

struct FfiConverterTypePqzAnonAvailability {
    static PqzAnonAvailability lift(RustBuffer);
    static RustBuffer lower(const PqzAnonAvailability &);
    static PqzAnonAvailability read(RustStream &);
    static void write(RustStream &, const PqzAnonAvailability &);
    static uint64_t allocation_size(const PqzAnonAvailability &);
};

struct FfiConverterTypePqzAnonCustody {
    static PqzAnonCustody lift(RustBuffer);
    static RustBuffer lower(const PqzAnonCustody &);
    static PqzAnonCustody read(RustStream &);
    static void write(RustStream &, const PqzAnonCustody &);
    static uint64_t allocation_size(const PqzAnonCustody &);
};

struct FfiConverterTypePqzAnonCustodyAttest {
    static PqzAnonCustodyAttest lift(RustBuffer);
    static RustBuffer lower(const PqzAnonCustodyAttest &);
    static PqzAnonCustodyAttest read(RustStream &);
    static void write(RustStream &, const PqzAnonCustodyAttest &);
    static uint64_t allocation_size(const PqzAnonCustodyAttest &);
};

struct FfiConverterTypePqzAnonCustodyAttestation {
    static PqzAnonCustodyAttestation lift(RustBuffer);
    static RustBuffer lower(const PqzAnonCustodyAttestation &);
    static PqzAnonCustodyAttestation read(RustStream &);
    static void write(RustStream &, const PqzAnonCustodyAttestation &);
    static uint64_t allocation_size(const PqzAnonCustodyAttestation &);
};

struct FfiConverterTypePqzAnonCustodyAttested {
    static PqzAnonCustodyAttested lift(RustBuffer);
    static RustBuffer lower(const PqzAnonCustodyAttested &);
    static PqzAnonCustodyAttested read(RustStream &);
    static void write(RustStream &, const PqzAnonCustodyAttested &);
    static uint64_t allocation_size(const PqzAnonCustodyAttested &);
};

struct FfiConverterTypePqzAnonCustodyCheck {
    static PqzAnonCustodyCheck lift(RustBuffer);
    static RustBuffer lower(const PqzAnonCustodyCheck &);
    static PqzAnonCustodyCheck read(RustStream &);
    static void write(RustStream &, const PqzAnonCustodyCheck &);
    static uint64_t allocation_size(const PqzAnonCustodyCheck &);
};

struct FfiConverterTypePqzAnonDelivery {
    static PqzAnonDelivery lift(RustBuffer);
    static RustBuffer lower(const PqzAnonDelivery &);
    static PqzAnonDelivery read(RustStream &);
    static void write(RustStream &, const PqzAnonDelivery &);
    static uint64_t allocation_size(const PqzAnonDelivery &);
};

struct FfiConverterTypePqzAnonDepositHidden {
    static PqzAnonDepositHidden lift(RustBuffer);
    static RustBuffer lower(const PqzAnonDepositHidden &);
    static PqzAnonDepositHidden read(RustStream &);
    static void write(RustStream &, const PqzAnonDepositHidden &);
    static uint64_t allocation_size(const PqzAnonDepositHidden &);
};

struct FfiConverterTypePqzAnonDepositPublic {
    static PqzAnonDepositPublic lift(RustBuffer);
    static RustBuffer lower(const PqzAnonDepositPublic &);
    static PqzAnonDepositPublic read(RustStream &);
    static void write(RustStream &, const PqzAnonDepositPublic &);
    static uint64_t allocation_size(const PqzAnonDepositPublic &);
};

struct FfiConverterTypePqzAnonExclude {
    static PqzAnonExclude lift(RustBuffer);
    static RustBuffer lower(const PqzAnonExclude &);
    static PqzAnonExclude read(RustStream &);
    static void write(RustStream &, const PqzAnonExclude &);
    static uint64_t allocation_size(const PqzAnonExclude &);
};

struct FfiConverterTypePqzAnonGroupDepositHidden {
    static PqzAnonGroupDepositHidden lift(RustBuffer);
    static RustBuffer lower(const PqzAnonGroupDepositHidden &);
    static PqzAnonGroupDepositHidden read(RustStream &);
    static void write(RustStream &, const PqzAnonGroupDepositHidden &);
    static uint64_t allocation_size(const PqzAnonGroupDepositHidden &);
};

struct FfiConverterTypePqzAnonGroupDepositPublic {
    static PqzAnonGroupDepositPublic lift(RustBuffer);
    static RustBuffer lower(const PqzAnonGroupDepositPublic &);
    static PqzAnonGroupDepositPublic read(RustStream &);
    static void write(RustStream &, const PqzAnonGroupDepositPublic &);
    static uint64_t allocation_size(const PqzAnonGroupDepositPublic &);
};

struct FfiConverterTypePqzAnonHandoff {
    static PqzAnonHandoff lift(RustBuffer);
    static RustBuffer lower(const PqzAnonHandoff &);
    static PqzAnonHandoff read(RustStream &);
    static void write(RustStream &, const PqzAnonHandoff &);
    static uint64_t allocation_size(const PqzAnonHandoff &);
};

struct FfiConverterTypePqzAnonNote {
    static PqzAnonNote lift(RustBuffer);
    static RustBuffer lower(const PqzAnonNote &);
    static PqzAnonNote read(RustStream &);
    static void write(RustStream &, const PqzAnonNote &);
    static uint64_t allocation_size(const PqzAnonNote &);
};

struct FfiConverterTypePqzAnonNotes {
    static PqzAnonNotes lift(RustBuffer);
    static RustBuffer lower(const PqzAnonNotes &);
    static PqzAnonNotes read(RustStream &);
    static void write(RustStream &, const PqzAnonNotes &);
    static uint64_t allocation_size(const PqzAnonNotes &);
};

struct FfiConverterTypePqzAnonPayoutHandoff {
    static PqzAnonPayoutHandoff lift(RustBuffer);
    static RustBuffer lower(const PqzAnonPayoutHandoff &);
    static PqzAnonPayoutHandoff read(RustStream &);
    static void write(RustStream &, const PqzAnonPayoutHandoff &);
    static uint64_t allocation_size(const PqzAnonPayoutHandoff &);
};

struct FfiConverterTypePqzAnonPostAspRoot {
    static PqzAnonPostAspRoot lift(RustBuffer);
    static RustBuffer lower(const PqzAnonPostAspRoot &);
    static PqzAnonPostAspRoot read(RustStream &);
    static void write(RustStream &, const PqzAnonPostAspRoot &);
    static uint64_t allocation_size(const PqzAnonPostAspRoot &);
};

struct FfiConverterTypePqzAnonRagequit {
    static PqzAnonRagequit lift(RustBuffer);
    static RustBuffer lower(const PqzAnonRagequit &);
    static PqzAnonRagequit read(RustStream &);
    static void write(RustStream &, const PqzAnonRagequit &);
    static uint64_t allocation_size(const PqzAnonRagequit &);
};

struct FfiConverterTypePqzAnonRagequitHandoff {
    static PqzAnonRagequitHandoff lift(RustBuffer);
    static RustBuffer lower(const PqzAnonRagequitHandoff &);
    static PqzAnonRagequitHandoff read(RustStream &);
    static void write(RustStream &, const PqzAnonRagequitHandoff &);
    static uint64_t allocation_size(const PqzAnonRagequitHandoff &);
};

struct FfiConverterTypePqzAnonRagequitProve {
    static PqzAnonRagequitProve lift(RustBuffer);
    static RustBuffer lower(const PqzAnonRagequitProve &);
    static PqzAnonRagequitProve read(RustStream &);
    static void write(RustStream &, const PqzAnonRagequitProve &);
    static uint64_t allocation_size(const PqzAnonRagequitProve &);
};

struct FfiConverterTypePqzAnonRagequitSign {
    static PqzAnonRagequitSign lift(RustBuffer);
    static RustBuffer lower(const PqzAnonRagequitSign &);
    static PqzAnonRagequitSign read(RustStream &);
    static void write(RustStream &, const PqzAnonRagequitSign &);
    static uint64_t allocation_size(const PqzAnonRagequitSign &);
};

struct FfiConverterTypePqzAnonRagequitTerms {
    static PqzAnonRagequitTerms lift(RustBuffer);
    static RustBuffer lower(const PqzAnonRagequitTerms &);
    static PqzAnonRagequitTerms read(RustStream &);
    static void write(RustStream &, const PqzAnonRagequitTerms &);
    static uint64_t allocation_size(const PqzAnonRagequitTerms &);
};

struct FfiConverterTypePqzAnonRelayer {
    static PqzAnonRelayer lift(RustBuffer);
    static RustBuffer lower(const PqzAnonRelayer &);
    static PqzAnonRelayer read(RustStream &);
    static void write(RustStream &, const PqzAnonRelayer &);
    static uint64_t allocation_size(const PqzAnonRelayer &);
};

struct FfiConverterTypePqzAnonRequestAuth {
    static PqzAnonRequestAuth lift(RustBuffer);
    static RustBuffer lower(const PqzAnonRequestAuth &);
    static PqzAnonRequestAuth read(RustStream &);
    static void write(RustStream &, const PqzAnonRequestAuth &);
    static uint64_t allocation_size(const PqzAnonRequestAuth &);
};

struct FfiConverterTypePqzAnonRequestReview {
    static PqzAnonRequestReview lift(RustBuffer);
    static RustBuffer lower(const PqzAnonRequestReview &);
    static PqzAnonRequestReview read(RustStream &);
    static void write(RustStream &, const PqzAnonRequestReview &);
    static uint64_t allocation_size(const PqzAnonRequestReview &);
};

struct FfiConverterTypePqzAnonScanRequest {
    static PqzAnonScanRequest lift(RustBuffer);
    static RustBuffer lower(const PqzAnonScanRequest &);
    static PqzAnonScanRequest read(RustStream &);
    static void write(RustStream &, const PqzAnonScanRequest &);
    static uint64_t allocation_size(const PqzAnonScanRequest &);
};

struct FfiConverterTypePqzAnonSpend {
    static PqzAnonSpend lift(RustBuffer);
    static RustBuffer lower(const PqzAnonSpend &);
    static PqzAnonSpend read(RustStream &);
    static void write(RustStream &, const PqzAnonSpend &);
    static uint64_t allocation_size(const PqzAnonSpend &);
};

struct FfiConverterTypePqzAnonTaxContinue {
    static PqzAnonTaxContinue lift(RustBuffer);
    static RustBuffer lower(const PqzAnonTaxContinue &);
    static PqzAnonTaxContinue read(RustStream &);
    static void write(RustStream &, const PqzAnonTaxContinue &);
    static uint64_t allocation_size(const PqzAnonTaxContinue &);
};

struct FfiConverterTypePqzAnonTaxPaid {
    static PqzAnonTaxPaid lift(RustBuffer);
    static RustBuffer lower(const PqzAnonTaxPaid &);
    static PqzAnonTaxPaid read(RustStream &);
    static void write(RustStream &, const PqzAnonTaxPaid &);
    static uint64_t allocation_size(const PqzAnonTaxPaid &);
};

struct FfiConverterTypePqzAnonTaxPay {
    static PqzAnonTaxPay lift(RustBuffer);
    static RustBuffer lower(const PqzAnonTaxPay &);
    static PqzAnonTaxPay read(RustStream &);
    static void write(RustStream &, const PqzAnonTaxPay &);
    static uint64_t allocation_size(const PqzAnonTaxPay &);
};

struct FfiConverterTypePqzAnonTaxTerms {
    static PqzAnonTaxTerms lift(RustBuffer);
    static RustBuffer lower(const PqzAnonTaxTerms &);
    static PqzAnonTaxTerms read(RustStream &);
    static void write(RustStream &, const PqzAnonTaxTerms &);
    static uint64_t allocation_size(const PqzAnonTaxTerms &);
};

struct FfiConverterTypePqzAnonVersion {
    static PqzAnonVersion lift(RustBuffer);
    static RustBuffer lower(const PqzAnonVersion &);
    static PqzAnonVersion read(RustStream &);
    static void write(RustStream &, const PqzAnonVersion &);
    static uint64_t allocation_size(const PqzAnonVersion &);
};

struct FfiConverterTypePqzAnonVersions {
    static PqzAnonVersions lift(RustBuffer);
    static RustBuffer lower(const PqzAnonVersions &);
    static PqzAnonVersions read(RustStream &);
    static void write(RustStream &, const PqzAnonVersions &);
    static uint64_t allocation_size(const PqzAnonVersions &);
};

struct FfiConverterTypePqzAnonViewExport {
    static PqzAnonViewExport lift(RustBuffer);
    static RustBuffer lower(const PqzAnonViewExport &);
    static PqzAnonViewExport read(RustStream &);
    static void write(RustStream &, const PqzAnonViewExport &);
    static uint64_t allocation_size(const PqzAnonViewExport &);
};

struct FfiConverterTypePqzAnonViewImport {
    static PqzAnonViewImport lift(RustBuffer);
    static RustBuffer lower(const PqzAnonViewImport &);
    static PqzAnonViewImport read(RustStream &);
    static void write(RustStream &, const PqzAnonViewImport &);
    static uint64_t allocation_size(const PqzAnonViewImport &);
};

struct FfiConverterTypePqzAnonViewScope {
    static PqzAnonViewScope lift(RustBuffer);
    static RustBuffer lower(const PqzAnonViewScope &);
    static PqzAnonViewScope read(RustStream &);
    static void write(RustStream &, const PqzAnonViewScope &);
    static uint64_t allocation_size(const PqzAnonViewScope &);
};

struct FfiConverterTypePqzAnonWithdraw {
    static PqzAnonWithdraw lift(RustBuffer);
    static RustBuffer lower(const PqzAnonWithdraw &);
    static PqzAnonWithdraw read(RustStream &);
    static void write(RustStream &, const PqzAnonWithdraw &);
    static uint64_t allocation_size(const PqzAnonWithdraw &);
};

struct FfiConverterTypePqzAnonWithdrawState {
    static PqzAnonWithdrawState lift(RustBuffer);
    static RustBuffer lower(const PqzAnonWithdrawState &);
    static PqzAnonWithdrawState read(RustStream &);
    static void write(RustStream &, const PqzAnonWithdrawState &);
    static uint64_t allocation_size(const PqzAnonWithdrawState &);
};

struct FfiConverterTypePqzAuditLeg {
    static PqzAuditLeg lift(RustBuffer);
    static RustBuffer lower(const PqzAuditLeg &);
    static PqzAuditLeg read(RustStream &);
    static void write(RustStream &, const PqzAuditLeg &);
    static uint64_t allocation_size(const PqzAuditLeg &);
};

struct FfiConverterTypePqzAuditRead {
    static PqzAuditRead lift(RustBuffer);
    static RustBuffer lower(const PqzAuditRead &);
    static PqzAuditRead read(RustStream &);
    static void write(RustStream &, const PqzAuditRead &);
    static uint64_t allocation_size(const PqzAuditRead &);
};

struct FfiConverterTypePqzAuditReadRequest {
    static PqzAuditReadRequest lift(RustBuffer);
    static RustBuffer lower(const PqzAuditReadRequest &);
    static PqzAuditReadRequest read(RustStream &);
    static void write(RustStream &, const PqzAuditReadRequest &);
    static uint64_t allocation_size(const PqzAuditReadRequest &);
};

struct FfiConverterTypePqzAuditTax {
    static PqzAuditTax lift(RustBuffer);
    static RustBuffer lower(const PqzAuditTax &);
    static PqzAuditTax read(RustStream &);
    static void write(RustStream &, const PqzAuditTax &);
    static uint64_t allocation_size(const PqzAuditTax &);
};

struct FfiConverterTypePqzBalance {
    static PqzBalance lift(RustBuffer);
    static RustBuffer lower(const PqzBalance &);
    static PqzBalance read(RustStream &);
    static void write(RustStream &, const PqzBalance &);
    static uint64_t allocation_size(const PqzBalance &);
};

struct FfiConverterTypePqzBalanceAll {
    static PqzBalanceAll lift(RustBuffer);
    static RustBuffer lower(const PqzBalanceAll &);
    static PqzBalanceAll read(RustStream &);
    static void write(RustStream &, const PqzBalanceAll &);
    static uint64_t allocation_size(const PqzBalanceAll &);
};

struct FfiConverterTypePqzBalanceRequest {
    static PqzBalanceRequest lift(RustBuffer);
    static RustBuffer lower(const PqzBalanceRequest &);
    static PqzBalanceRequest read(RustStream &);
    static void write(RustStream &, const PqzBalanceRequest &);
    static uint64_t allocation_size(const PqzBalanceRequest &);
};

struct FfiConverterTypePqzHiddenFee {
    static PqzHiddenFee lift(RustBuffer);
    static RustBuffer lower(const PqzHiddenFee &);
    static PqzHiddenFee read(RustStream &);
    static void write(RustStream &, const PqzHiddenFee &);
    static uint64_t allocation_size(const PqzHiddenFee &);
};

struct FfiConverterTypePqzLeg {
    static PqzLeg lift(RustBuffer);
    static RustBuffer lower(const PqzLeg &);
    static PqzLeg read(RustStream &);
    static void write(RustStream &, const PqzLeg &);
    static uint64_t allocation_size(const PqzLeg &);
};

struct FfiConverterTypePqzOwnerRollOver {
    static PqzOwnerRollOver lift(RustBuffer);
    static RustBuffer lower(const PqzOwnerRollOver &);
    static PqzOwnerRollOver read(RustStream &);
    static void write(RustStream &, const PqzOwnerRollOver &);
    static uint64_t allocation_size(const PqzOwnerRollOver &);
};

struct FfiConverterTypePqzReceived {
    static PqzReceived lift(RustBuffer);
    static RustBuffer lower(const PqzReceived &);
    static PqzReceived read(RustStream &);
    static void write(RustStream &, const PqzReceived &);
    static uint64_t allocation_size(const PqzReceived &);
};

struct FfiConverterTypePqzReceivedPage {
    static PqzReceivedPage lift(RustBuffer);
    static RustBuffer lower(const PqzReceivedPage &);
    static PqzReceivedPage read(RustStream &);
    static void write(RustStream &, const PqzReceivedPage &);
    static uint64_t allocation_size(const PqzReceivedPage &);
};

struct FfiConverterTypePqzReceivedRequest {
    static PqzReceivedRequest lift(RustBuffer);
    static RustBuffer lower(const PqzReceivedRequest &);
    static PqzReceivedRequest read(RustStream &);
    static void write(RustStream &, const PqzReceivedRequest &);
    static uint64_t allocation_size(const PqzReceivedRequest &);
};

struct FfiConverterTypePqzReceivedTax {
    static PqzReceivedTax lift(RustBuffer);
    static RustBuffer lower(const PqzReceivedTax &);
    static PqzReceivedTax read(RustStream &);
    static void write(RustStream &, const PqzReceivedTax &);
    static uint64_t allocation_size(const PqzReceivedTax &);
};

struct FfiConverterTypePqzScopedKeyRegistration {
    static PqzScopedKeyRegistration lift(RustBuffer);
    static RustBuffer lower(const PqzScopedKeyRegistration &);
    static PqzScopedKeyRegistration read(RustStream &);
    static void write(RustStream &, const PqzScopedKeyRegistration &);
    static uint64_t allocation_size(const PqzScopedKeyRegistration &);
};

struct FfiConverterTypePqzScopedKeyReview {
    static PqzScopedKeyReview lift(RustBuffer);
    static RustBuffer lower(const PqzScopedKeyReview &);
    static PqzScopedKeyReview read(RustStream &);
    static void write(RustStream &, const PqzScopedKeyReview &);
    static uint64_t allocation_size(const PqzScopedKeyReview &);
};

struct FfiConverterTypePqzSecondAuditor {
    static PqzSecondAuditor lift(RustBuffer);
    static RustBuffer lower(const PqzSecondAuditor &);
    static PqzSecondAuditor read(RustStream &);
    static void write(RustStream &, const PqzSecondAuditor &);
    static uint64_t allocation_size(const PqzSecondAuditor &);
};

struct FfiConverterTypePqzSecondAuditorDisclosure {
    static PqzSecondAuditorDisclosure lift(RustBuffer);
    static RustBuffer lower(const PqzSecondAuditorDisclosure &);
    static PqzSecondAuditorDisclosure read(RustStream &);
    static void write(RustStream &, const PqzSecondAuditorDisclosure &);
    static uint64_t allocation_size(const PqzSecondAuditorDisclosure &);
};

struct FfiConverterTypePqzSecondAuditorDisclosureRequest {
    static PqzSecondAuditorDisclosureRequest lift(RustBuffer);
    static RustBuffer lower(const PqzSecondAuditorDisclosureRequest &);
    static PqzSecondAuditorDisclosureRequest read(RustStream &);
    static void write(RustStream &, const PqzSecondAuditorDisclosureRequest &);
    static uint64_t allocation_size(const PqzSecondAuditorDisclosureRequest &);
};

struct FfiConverterTypePqzSecondAuditorEntry {
    static PqzSecondAuditorEntry lift(RustBuffer);
    static RustBuffer lower(const PqzSecondAuditorEntry &);
    static PqzSecondAuditorEntry read(RustStream &);
    static void write(RustStream &, const PqzSecondAuditorEntry &);
    static uint64_t allocation_size(const PqzSecondAuditorEntry &);
};

struct FfiConverterTypePqzSecondAuditorList {
    static PqzSecondAuditorList lift(RustBuffer);
    static RustBuffer lower(const PqzSecondAuditorList &);
    static PqzSecondAuditorList read(RustStream &);
    static void write(RustStream &, const PqzSecondAuditorList &);
    static uint64_t allocation_size(const PqzSecondAuditorList &);
};

struct FfiConverterTypePqzSecondAuditorListRequest {
    static PqzSecondAuditorListRequest lift(RustBuffer);
    static RustBuffer lower(const PqzSecondAuditorListRequest &);
    static PqzSecondAuditorListRequest read(RustStream &);
    static void write(RustStream &, const PqzSecondAuditorListRequest &);
    static uint64_t allocation_size(const PqzSecondAuditorListRequest &);
};

struct FfiConverterTypePqzSecondAuditorOf {
    static PqzSecondAuditorOf lift(RustBuffer);
    static RustBuffer lower(const PqzSecondAuditorOf &);
    static PqzSecondAuditorOf read(RustStream &);
    static void write(RustStream &, const PqzSecondAuditorOf &);
    static uint64_t allocation_size(const PqzSecondAuditorOf &);
};

struct FfiConverterTypePqzSecondAuditorPayer {
    static PqzSecondAuditorPayer lift(RustBuffer);
    static RustBuffer lower(const PqzSecondAuditorPayer &);
    static PqzSecondAuditorPayer read(RustStream &);
    static void write(RustStream &, const PqzSecondAuditorPayer &);
    static uint64_t allocation_size(const PqzSecondAuditorPayer &);
};

struct FfiConverterTypePqzSecondAuditorPlace {
    static PqzSecondAuditorPlace lift(RustBuffer);
    static RustBuffer lower(const PqzSecondAuditorPlace &);
    static PqzSecondAuditorPlace read(RustStream &);
    static void write(RustStream &, const PqzSecondAuditorPlace &);
    static uint64_t allocation_size(const PqzSecondAuditorPlace &);
};

struct FfiConverterTypePqzSecondAuditorRead {
    static PqzSecondAuditorRead lift(RustBuffer);
    static RustBuffer lower(const PqzSecondAuditorRead &);
    static PqzSecondAuditorRead read(RustStream &);
    static void write(RustStream &, const PqzSecondAuditorRead &);
    static uint64_t allocation_size(const PqzSecondAuditorRead &);
};

struct FfiConverterTypePqzSecondAuditorReadRequest {
    static PqzSecondAuditorReadRequest lift(RustBuffer);
    static RustBuffer lower(const PqzSecondAuditorReadRequest &);
    static PqzSecondAuditorReadRequest read(RustStream &);
    static void write(RustStream &, const PqzSecondAuditorReadRequest &);
    static uint64_t allocation_size(const PqzSecondAuditorReadRequest &);
};

struct FfiConverterTypePqzSecondReview {
    static PqzSecondReview lift(RustBuffer);
    static RustBuffer lower(const PqzSecondReview &);
    static PqzSecondReview read(RustStream &);
    static void write(RustStream &, const PqzSecondReview &);
    static uint64_t allocation_size(const PqzSecondReview &);
};

struct FfiConverterTypePqzShield {
    static PqzShield lift(RustBuffer);
    static RustBuffer lower(const PqzShield &);
    static PqzShield read(RustStream &);
    static void write(RustStream &, const PqzShield &);
    static uint64_t allocation_size(const PqzShield &);
};

struct FfiConverterTypePqzShieldPayer {
    static PqzShieldPayer lift(RustBuffer);
    static RustBuffer lower(const PqzShieldPayer &);
    static PqzShieldPayer read(RustStream &);
    static void write(RustStream &, const PqzShieldPayer &);
    static uint64_t allocation_size(const PqzShieldPayer &);
};

struct FfiConverterTypePqzSignerConfig {
    static PqzSignerConfig lift(RustBuffer);
    static RustBuffer lower(const PqzSignerConfig &);
    static PqzSignerConfig read(RustStream &);
    static void write(RustStream &, const PqzSignerConfig &);
    static uint64_t allocation_size(const PqzSignerConfig &);
};

struct FfiConverterTypePqzStoreConfig {
    static PqzStoreConfig lift(RustBuffer);
    static RustBuffer lower(const PqzStoreConfig &);
    static PqzStoreConfig read(RustStream &);
    static void write(RustStream &, const PqzStoreConfig &);
    static uint64_t allocation_size(const PqzStoreConfig &);
};

struct FfiConverterTypePqzTaxChange {
    static PqzTaxChange lift(RustBuffer);
    static RustBuffer lower(const PqzTaxChange &);
    static PqzTaxChange read(RustStream &);
    static void write(RustStream &, const PqzTaxChange &);
    static uint64_t allocation_size(const PqzTaxChange &);
};

struct FfiConverterTypePqzTaxInvoiceRequest {
    static PqzTaxInvoiceRequest lift(RustBuffer);
    static RustBuffer lower(const PqzTaxInvoiceRequest &);
    static PqzTaxInvoiceRequest read(RustStream &);
    static void write(RustStream &, const PqzTaxInvoiceRequest &);
    static uint64_t allocation_size(const PqzTaxInvoiceRequest &);
};

struct FfiConverterTypePqzTaxPayment {
    static PqzTaxPayment lift(RustBuffer);
    static RustBuffer lower(const PqzTaxPayment &);
    static PqzTaxPayment read(RustStream &);
    static void write(RustStream &, const PqzTaxPayment &);
    static uint64_t allocation_size(const PqzTaxPayment &);
};

struct FfiConverterTypePqzTaxReceivedPage {
    static PqzTaxReceivedPage lift(RustBuffer);
    static RustBuffer lower(const PqzTaxReceivedPage &);
    static PqzTaxReceivedPage read(RustStream &);
    static void write(RustStream &, const PqzTaxReceivedPage &);
    static uint64_t allocation_size(const PqzTaxReceivedPage &);
};

struct FfiConverterTypePqzTaxReference {
    static PqzTaxReference lift(RustBuffer);
    static RustBuffer lower(const PqzTaxReference &);
    static PqzTaxReference read(RustStream &);
    static void write(RustStream &, const PqzTaxReference &);
    static uint64_t allocation_size(const PqzTaxReference &);
};

struct FfiConverterTypePqzTaxReread {
    static PqzTaxReread lift(RustBuffer);
    static RustBuffer lower(const PqzTaxReread &);
    static PqzTaxReread read(RustStream &);
    static void write(RustStream &, const PqzTaxReread &);
    static uint64_t allocation_size(const PqzTaxReread &);
};

struct FfiConverterTypePqzTaxReview {
    static PqzTaxReview lift(RustBuffer);
    static RustBuffer lower(const PqzTaxReview &);
    static PqzTaxReview read(RustStream &);
    static void write(RustStream &, const PqzTaxReview &);
    static uint64_t allocation_size(const PqzTaxReview &);
};

struct FfiConverterTypePqzTaxSent {
    static PqzTaxSent lift(RustBuffer);
    static RustBuffer lower(const PqzTaxSent &);
    static PqzTaxSent read(RustStream &);
    static void write(RustStream &, const PqzTaxSent &);
    static uint64_t allocation_size(const PqzTaxSent &);
};

struct FfiConverterTypePqzTaxSentAmounts {
    static PqzTaxSentAmounts lift(RustBuffer);
    static RustBuffer lower(const PqzTaxSentAmounts &);
    static PqzTaxSentAmounts read(RustStream &);
    static void write(RustStream &, const PqzTaxSentAmounts &);
    static uint64_t allocation_size(const PqzTaxSentAmounts &);
};

struct FfiConverterTypePqzTaxSentPayment {
    static PqzTaxSentPayment lift(RustBuffer);
    static RustBuffer lower(const PqzTaxSentPayment &);
    static PqzTaxSentPayment read(RustStream &);
    static void write(RustStream &, const PqzTaxSentPayment &);
    static uint64_t allocation_size(const PqzTaxSentPayment &);
};

struct FfiConverterTypePqzTaxSentRequest {
    static PqzTaxSentRequest lift(RustBuffer);
    static RustBuffer lower(const PqzTaxSentRequest &);
    static PqzTaxSentRequest read(RustStream &);
    static void write(RustStream &, const PqzTaxSentRequest &);
    static uint64_t allocation_size(const PqzTaxSentRequest &);
};

struct FfiConverterTypePqzTransfer {
    static PqzTransfer lift(RustBuffer);
    static RustBuffer lower(const PqzTransfer &);
    static PqzTransfer read(RustStream &);
    static void write(RustStream &, const PqzTransfer &);
    static uint64_t allocation_size(const PqzTransfer &);
};

struct FfiConverterTypePqzTransferMulti {
    static PqzTransferMulti lift(RustBuffer);
    static RustBuffer lower(const PqzTransferMulti &);
    static PqzTransferMulti read(RustStream &);
    static void write(RustStream &, const PqzTransferMulti &);
    static uint64_t allocation_size(const PqzTransferMulti &);
};

struct FfiConverterTypePqzUnshield {
    static PqzUnshield lift(RustBuffer);
    static RustBuffer lower(const PqzUnshield &);
    static PqzUnshield read(RustStream &);
    static void write(RustStream &, const PqzUnshield &);
    static uint64_t allocation_size(const PqzUnshield &);
};

struct FfiConverterTypePqzUnshieldUnwrap {
    static PqzUnshieldUnwrap lift(RustBuffer);
    static RustBuffer lower(const PqzUnshieldUnwrap &);
    static PqzUnshieldUnwrap read(RustStream &);
    static void write(RustStream &, const PqzUnshieldUnwrap &);
    static uint64_t allocation_size(const PqzUnshieldUnwrap &);
};

struct FfiConverterTypePqzVerdictRequest {
    static PqzVerdictRequest lift(RustBuffer);
    static RustBuffer lower(const PqzVerdictRequest &);
    static PqzVerdictRequest read(RustStream &);
    static void write(RustStream &, const PqzVerdictRequest &);
    static uint64_t allocation_size(const PqzVerdictRequest &);
};

struct FfiConverterTypePqzWrapShield {
    static PqzWrapShield lift(RustBuffer);
    static RustBuffer lower(const PqzWrapShield &);
    static PqzWrapShield read(RustStream &);
    static void write(RustStream &, const PqzWrapShield &);
    static uint64_t allocation_size(const PqzWrapShield &);
};

struct FfiConverterTypeProfileSdkConfig {
    static ProfileSdkConfig lift(RustBuffer);
    static RustBuffer lower(const ProfileSdkConfig &);
    static ProfileSdkConfig read(RustStream &);
    static void write(RustStream &, const ProfileSdkConfig &);
    static uint64_t allocation_size(const ProfileSdkConfig &);
};

struct FfiConverterTypeProfileSettings {
    static ProfileSettings lift(RustBuffer);
    static RustBuffer lower(const ProfileSettings &);
    static ProfileSettings read(RustStream &);
    static void write(RustStream &, const ProfileSettings &);
    static uint64_t allocation_size(const ProfileSettings &);
};

struct FfiConverterTypeProfilesConfig {
    static ProfilesConfig lift(RustBuffer);
    static RustBuffer lower(const ProfilesConfig &);
    static ProfilesConfig read(RustStream &);
    static void write(RustStream &, const ProfilesConfig &);
    static uint64_t allocation_size(const ProfilesConfig &);
};

struct FfiConverterTypePublicWrapFacts {
    static PublicWrapFacts lift(RustBuffer);
    static RustBuffer lower(const PublicWrapFacts &);
    static PublicWrapFacts read(RustStream &);
    static void write(RustStream &, const PublicWrapFacts &);
    static uint64_t allocation_size(const PublicWrapFacts &);
};

struct FfiConverterTypePublicWrapPlaces {
    static PublicWrapPlaces lift(RustBuffer);
    static RustBuffer lower(const PublicWrapPlaces &);
    static PublicWrapPlaces read(RustStream &);
    static void write(RustStream &, const PublicWrapPlaces &);
    static uint64_t allocation_size(const PublicWrapPlaces &);
};

struct FfiConverterTypePublicWraps {
    static PublicWraps lift(RustBuffer);
    static RustBuffer lower(const PublicWraps &);
    static PublicWraps read(RustStream &);
    static void write(RustStream &, const PublicWraps &);
    static uint64_t allocation_size(const PublicWraps &);
};

struct FfiConverterTypePublicWrapsCreated {
    static PublicWrapsCreated lift(RustBuffer);
    static RustBuffer lower(const PublicWrapsCreated &);
    static PublicWrapsCreated read(RustStream &);
    static void write(RustStream &, const PublicWrapsCreated &);
    static uint64_t allocation_size(const PublicWrapsCreated &);
};

struct FfiConverterTypeRegister {
    static Register lift(RustBuffer);
    static RustBuffer lower(const Register &);
    static Register read(RustStream &);
    static void write(RustStream &, const Register &);
    static uint64_t allocation_size(const Register &);
};

struct FfiConverterTypeRegisterArgs {
    static RegisterArgs lift(RustBuffer);
    static RustBuffer lower(const RegisterArgs &);
    static RegisterArgs read(RustStream &);
    static void write(RustStream &, const RegisterArgs &);
    static uint64_t allocation_size(const RegisterArgs &);
};

struct FfiConverterTypeRegisterAttrs {
    static RegisterAttrs lift(RustBuffer);
    static RustBuffer lower(const RegisterAttrs &);
    static RegisterAttrs read(RustStream &);
    static void write(RustStream &, const RegisterAttrs &);
    static uint64_t allocation_size(const RegisterAttrs &);
};

struct FfiConverterTypeRegisterPqzScopedKey {
    static RegisterPqzScopedKey lift(RustBuffer);
    static RustBuffer lower(const RegisterPqzScopedKey &);
    static RegisterPqzScopedKey read(RustStream &);
    static void write(RustStream &, const RegisterPqzScopedKey &);
    static uint64_t allocation_size(const RegisterPqzScopedKey &);
};

struct FfiConverterTypeRegistrationBlob {
    static RegistrationBlob lift(RustBuffer);
    static RustBuffer lower(const RegistrationBlob &);
    static RegistrationBlob read(RustStream &);
    static void write(RustStream &, const RegistrationBlob &);
    static uint64_t allocation_size(const RegistrationBlob &);
};

struct FfiConverterTypeRegistrationGas {
    static RegistrationGas lift(RustBuffer);
    static RustBuffer lower(const RegistrationGas &);
    static RegistrationGas read(RustStream &);
    static void write(RustStream &, const RegistrationGas &);
    static uint64_t allocation_size(const RegistrationGas &);
};

struct FfiConverterTypeRegistrationState {
    static RegistrationState lift(RustBuffer);
    static RustBuffer lower(const RegistrationState &);
    static RegistrationState read(RustStream &);
    static void write(RustStream &, const RegistrationState &);
    static uint64_t allocation_size(const RegistrationState &);
};

struct FfiConverterTypeRegistryJob {
    static RegistryJob lift(RustBuffer);
    static RustBuffer lower(const RegistryJob &);
    static RegistryJob read(RustStream &);
    static void write(RustStream &, const RegistryJob &);
    static uint64_t allocation_size(const RegistryJob &);
};

struct FfiConverterTypeRelayFee {
    static RelayFee lift(RustBuffer);
    static RustBuffer lower(const RelayFee &);
    static RelayFee read(RustStream &);
    static void write(RustStream &, const RelayFee &);
    static uint64_t allocation_size(const RelayFee &);
};

struct FfiConverterTypeRemove {
    static Remove lift(RustBuffer);
    static RustBuffer lower(const Remove &);
    static Remove read(RustStream &);
    static void write(RustStream &, const Remove &);
    static uint64_t allocation_size(const Remove &);
};

struct FfiConverterTypeRescueVault {
    static RescueVault lift(RustBuffer);
    static RustBuffer lower(const RescueVault &);
    static RescueVault read(RustStream &);
    static void write(RustStream &, const RescueVault &);
    static uint64_t allocation_size(const RescueVault &);
};

struct FfiConverterTypeRestore {
    static Restore lift(RustBuffer);
    static RustBuffer lower(const Restore &);
    static Restore read(RustStream &);
    static void write(RustStream &, const Restore &);
    static uint64_t allocation_size(const Restore &);
};

struct FfiConverterTypeReviewField {
    static ReviewField lift(RustBuffer);
    static RustBuffer lower(const ReviewField &);
    static ReviewField read(RustStream &);
    static void write(RustStream &, const ReviewField &);
    static uint64_t allocation_size(const ReviewField &);
};

struct FfiConverterTypeReviewItem {
    static ReviewItem lift(RustBuffer);
    static RustBuffer lower(const ReviewItem &);
    static ReviewItem read(RustStream &);
    static void write(RustStream &, const ReviewItem &);
    static uint64_t allocation_size(const ReviewItem &);
};

struct FfiConverterTypeRevokeMandate {
    static RevokeMandate lift(RustBuffer);
    static RustBuffer lower(const RevokeMandate &);
    static RevokeMandate read(RustStream &);
    static void write(RustStream &, const RevokeMandate &);
    static uint64_t allocation_size(const RevokeMandate &);
};

struct FfiConverterTypeSePublic {
    static SePublic lift(RustBuffer);
    static RustBuffer lower(const SePublic &);
    static SePublic read(RustStream &);
    static void write(RustStream &, const SePublic &);
    static uint64_t allocation_size(const SePublic &);
};

struct FfiConverterTypeSeedInfo {
    static SeedInfo lift(RustBuffer);
    static RustBuffer lower(const SeedInfo &);
    static SeedInfo read(RustStream &);
    static void write(RustStream &, const SeedInfo &);
    static uint64_t allocation_size(const SeedInfo &);
};

struct FfiConverterTypeSessionSet {
    static SessionSet lift(RustBuffer);
    static RustBuffer lower(const SessionSet &);
    static SessionSet read(RustStream &);
    static void write(RustStream &, const SessionSet &);
    static uint64_t allocation_size(const SessionSet &);
};

struct FfiConverterTypeSetMandate {
    static SetMandate lift(RustBuffer);
    static RustBuffer lower(const SetMandate &);
    static SetMandate read(RustStream &);
    static void write(RustStream &, const SetMandate &);
    static uint64_t allocation_size(const SetMandate &);
};

struct FfiConverterTypeSetPayee {
    static SetPayee lift(RustBuffer);
    static RustBuffer lower(const SetPayee &);
    static SetPayee read(RustStream &);
    static void write(RustStream &, const SetPayee &);
    static uint64_t allocation_size(const SetPayee &);
};

struct FfiConverterTypeSignedOpBlob {
    static SignedOpBlob lift(RustBuffer);
    static RustBuffer lower(const SignedOpBlob &);
    static SignedOpBlob read(RustStream &);
    static void write(RustStream &, const SignedOpBlob &);
    static uint64_t allocation_size(const SignedOpBlob &);
};

struct FfiConverterTypeSignedOrder {
    static SignedOrder lift(RustBuffer);
    static RustBuffer lower(const SignedOrder &);
    static SignedOrder read(RustStream &);
    static void write(RustStream &, const SignedOrder &);
    static uint64_t allocation_size(const SignedOrder &);
};

struct FfiConverterTypeSignedRescue {
    static SignedRescue lift(RustBuffer);
    static RustBuffer lower(const SignedRescue &);
    static SignedRescue read(RustStream &);
    static void write(RustStream &, const SignedRescue &);
    static uint64_t allocation_size(const SignedRescue &);
};

struct FfiConverterTypeSmartOp {
    static SmartOp lift(RustBuffer);
    static RustBuffer lower(const SmartOp &);
    static SmartOp read(RustStream &);
    static void write(RustStream &, const SmartOp &);
    static uint64_t allocation_size(const SmartOp &);
};

struct FfiConverterTypeStepGas {
    static StepGas lift(RustBuffer);
    static RustBuffer lower(const StepGas &);
    static StepGas read(RustStream &);
    static void write(RustStream &, const StepGas &);
    static uint64_t allocation_size(const StepGas &);
};

struct FfiConverterTypeStorePolicy {
    static StorePolicy lift(RustBuffer);
    static RustBuffer lower(const StorePolicy &);
    static StorePolicy read(RustStream &);
    static void write(RustStream &, const StorePolicy &);
    static uint64_t allocation_size(const StorePolicy &);
};

struct FfiConverterTypeStoredItem {
    static StoredItem lift(RustBuffer);
    static RustBuffer lower(const StoredItem &);
    static StoredItem read(RustStream &);
    static void write(RustStream &, const StoredItem &);
    static uint64_t allocation_size(const StoredItem &);
};

struct FfiConverterTypeSubjectKeyArgs {
    static SubjectKeyArgs lift(RustBuffer);
    static RustBuffer lower(const SubjectKeyArgs &);
    static SubjectKeyArgs read(RustStream &);
    static void write(RustStream &, const SubjectKeyArgs &);
    static uint64_t allocation_size(const SubjectKeyArgs &);
};

struct FfiConverterTypeSubmitQuote {
    static SubmitQuote lift(RustBuffer);
    static RustBuffer lower(const SubmitQuote &);
    static SubmitQuote read(RustStream &);
    static void write(RustStream &, const SubmitQuote &);
    static uint64_t allocation_size(const SubmitQuote &);
};

struct FfiConverterTypeTaxClassView {
    static TaxClassView lift(RustBuffer);
    static RustBuffer lower(const TaxClassView &);
    static TaxClassView read(RustStream &);
    static void write(RustStream &, const TaxClassView &);
    static uint64_t allocation_size(const TaxClassView &);
};

struct FfiConverterTypeTaxFit {
    static TaxFit lift(RustBuffer);
    static RustBuffer lower(const TaxFit &);
    static TaxFit read(RustStream &);
    static void write(RustStream &, const TaxFit &);
    static uint64_t allocation_size(const TaxFit &);
};

struct FfiConverterTypeTaxInvoice {
    static TaxInvoice lift(RustBuffer);
    static RustBuffer lower(const TaxInvoice &);
    static TaxInvoice read(RustStream &);
    static void write(RustStream &, const TaxInvoice &);
    static uint64_t allocation_size(const TaxInvoice &);
};

struct FfiConverterTypeTaxLanding {
    static TaxLanding lift(RustBuffer);
    static RustBuffer lower(const TaxLanding &);
    static TaxLanding read(RustStream &);
    static void write(RustStream &, const TaxLanding &);
    static uint64_t allocation_size(const TaxLanding &);
};

struct FfiConverterTypeTaxOpened {
    static TaxOpened lift(RustBuffer);
    static RustBuffer lower(const TaxOpened &);
    static TaxOpened read(RustStream &);
    static void write(RustStream &, const TaxOpened &);
    static uint64_t allocation_size(const TaxOpened &);
};

struct FfiConverterTypeTaxReceived {
    static TaxReceived lift(RustBuffer);
    static RustBuffer lower(const TaxReceived &);
    static TaxReceived read(RustStream &);
    static void write(RustStream &, const TaxReceived &);
    static uint64_t allocation_size(const TaxReceived &);
};

struct FfiConverterTypeTaxSellerMatch {
    static TaxSellerMatch lift(RustBuffer);
    static RustBuffer lower(const TaxSellerMatch &);
    static TaxSellerMatch read(RustStream &);
    static void write(RustStream &, const TaxSellerMatch &);
    static uint64_t allocation_size(const TaxSellerMatch &);
};

struct FfiConverterTypeTokenBalance {
    static TokenBalance lift(RustBuffer);
    static RustBuffer lower(const TokenBalance &);
    static TokenBalance read(RustStream &);
    static void write(RustStream &, const TokenBalance &);
    static uint64_t allocation_size(const TokenBalance &);
};

struct FfiConverterTypeTokenInfo {
    static TokenInfo lift(RustBuffer);
    static RustBuffer lower(const TokenInfo &);
    static TokenInfo read(RustStream &);
    static void write(RustStream &, const TokenInfo &);
    static uint64_t allocation_size(const TokenInfo &);
};

struct FfiConverterTypeTradeOrder {
    static TradeOrder lift(RustBuffer);
    static RustBuffer lower(const TradeOrder &);
    static TradeOrder read(RustStream &);
    static void write(RustStream &, const TradeOrder &);
    static uint64_t allocation_size(const TradeOrder &);
};

struct FfiConverterTypeTransfer {
    static Transfer lift(RustBuffer);
    static RustBuffer lower(const Transfer &);
    static Transfer read(RustStream &);
    static void write(RustStream &, const Transfer &);
    static uint64_t allocation_size(const Transfer &);
};

struct FfiConverterTypeUaAcceptAdmin {
    static UaAcceptAdmin lift(RustBuffer);
    static RustBuffer lower(const UaAcceptAdmin &);
    static UaAcceptAdmin read(RustStream &);
    static void write(RustStream &, const UaAcceptAdmin &);
    static uint64_t allocation_size(const UaAcceptAdmin &);
};

struct FfiConverterTypeUaApproveDexRelease {
    static UaApproveDexRelease lift(RustBuffer);
    static RustBuffer lower(const UaApproveDexRelease &);
    static UaApproveDexRelease read(RustStream &);
    static void write(RustStream &, const UaApproveDexRelease &);
    static uint64_t allocation_size(const UaApproveDexRelease &);
};

struct FfiConverterTypeUaApproveRelease {
    static UaApproveRelease lift(RustBuffer);
    static RustBuffer lower(const UaApproveRelease &);
    static UaApproveRelease read(RustStream &);
    static void write(RustStream &, const UaApproveRelease &);
    static uint64_t allocation_size(const UaApproveRelease &);
};

struct FfiConverterTypeUaApproveTokenRelease {
    static UaApproveTokenRelease lift(RustBuffer);
    static RustBuffer lower(const UaApproveTokenRelease &);
    static UaApproveTokenRelease read(RustStream &);
    static void write(RustStream &, const UaApproveTokenRelease &);
    static uint64_t allocation_size(const UaApproveTokenRelease &);
};

struct FfiConverterTypeUaCancelGrant {
    static UaCancelGrant lift(RustBuffer);
    static RustBuffer lower(const UaCancelGrant &);
    static UaCancelGrant read(RustStream &);
    static void write(RustStream &, const UaCancelGrant &);
    static uint64_t allocation_size(const UaCancelGrant &);
};

struct FfiConverterTypeUaCancelNonce {
    static UaCancelNonce lift(RustBuffer);
    static RustBuffer lower(const UaCancelNonce &);
    static UaCancelNonce read(RustStream &);
    static void write(RustStream &, const UaCancelNonce &);
    static uint64_t allocation_size(const UaCancelNonce &);
};

struct FfiConverterTypeUaCancelNonceFor {
    static UaCancelNonceFor lift(RustBuffer);
    static RustBuffer lower(const UaCancelNonceFor &);
    static UaCancelNonceFor read(RustStream &);
    static void write(RustStream &, const UaCancelNonceFor &);
    static uint64_t allocation_size(const UaCancelNonceFor &);
};

struct FfiConverterTypeUaCancelRate {
    static UaCancelRate lift(RustBuffer);
    static RustBuffer lower(const UaCancelRate &);
    static UaCancelRate read(RustStream &);
    static void write(RustStream &, const UaCancelRate &);
    static uint64_t allocation_size(const UaCancelRate &);
};

struct FfiConverterTypeUaCreateDex {
    static UaCreateDex lift(RustBuffer);
    static RustBuffer lower(const UaCreateDex &);
    static UaCreateDex read(RustStream &);
    static void write(RustStream &, const UaCreateDex &);
    static uint64_t allocation_size(const UaCreateDex &);
};

struct FfiConverterTypeUaCreateInstance {
    static UaCreateInstance lift(RustBuffer);
    static RustBuffer lower(const UaCreateInstance &);
    static UaCreateInstance read(RustStream &);
    static void write(RustStream &, const UaCreateInstance &);
    static uint64_t allocation_size(const UaCreateInstance &);
};

struct FfiConverterTypeUaCreateToken {
    static UaCreateToken lift(RustBuffer);
    static RustBuffer lower(const UaCreateToken &);
    static UaCreateToken read(RustStream &);
    static void write(RustStream &, const UaCreateToken &);
    static uint64_t allocation_size(const UaCreateToken &);
};

struct FfiConverterTypeUaDeprecateDex {
    static UaDeprecateDex lift(RustBuffer);
    static RustBuffer lower(const UaDeprecateDex &);
    static UaDeprecateDex read(RustStream &);
    static void write(RustStream &, const UaDeprecateDex &);
    static uint64_t allocation_size(const UaDeprecateDex &);
};

struct FfiConverterTypeUaDeprecateRelease {
    static UaDeprecateRelease lift(RustBuffer);
    static RustBuffer lower(const UaDeprecateRelease &);
    static UaDeprecateRelease read(RustStream &);
    static void write(RustStream &, const UaDeprecateRelease &);
    static uint64_t allocation_size(const UaDeprecateRelease &);
};

struct FfiConverterTypeUaDeprecateToken {
    static UaDeprecateToken lift(RustBuffer);
    static RustBuffer lower(const UaDeprecateToken &);
    static UaDeprecateToken read(RustStream &);
    static void write(RustStream &, const UaDeprecateToken &);
    static uint64_t allocation_size(const UaDeprecateToken &);
};

struct FfiConverterTypeUaDisableAuditor {
    static UaDisableAuditor lift(RustBuffer);
    static RustBuffer lower(const UaDisableAuditor &);
    static UaDisableAuditor read(RustStream &);
    static void write(RustStream &, const UaDisableAuditor &);
    static uint64_t allocation_size(const UaDisableAuditor &);
};

struct FfiConverterTypeUaDisableFeature {
    static UaDisableFeature lift(RustBuffer);
    static RustBuffer lower(const UaDisableFeature &);
    static UaDisableFeature read(RustStream &);
    static void write(RustStream &, const UaDisableFeature &);
    static uint64_t allocation_size(const UaDisableFeature &);
};

struct FfiConverterTypeUaDisableWrap {
    static UaDisableWrap lift(RustBuffer);
    static RustBuffer lower(const UaDisableWrap &);
    static UaDisableWrap read(RustStream &);
    static void write(RustStream &, const UaDisableWrap &);
    static uint64_t allocation_size(const UaDisableWrap &);
};

struct FfiConverterTypeUaEnableAuditor {
    static UaEnableAuditor lift(RustBuffer);
    static RustBuffer lower(const UaEnableAuditor &);
    static UaEnableAuditor read(RustStream &);
    static void write(RustStream &, const UaEnableAuditor &);
    static uint64_t allocation_size(const UaEnableAuditor &);
};

struct FfiConverterTypeUaEnableFeature {
    static UaEnableFeature lift(RustBuffer);
    static RustBuffer lower(const UaEnableFeature &);
    static UaEnableFeature read(RustStream &);
    static void write(RustStream &, const UaEnableFeature &);
    static uint64_t allocation_size(const UaEnableFeature &);
};

struct FfiConverterTypeUaEnrolAuditorKey {
    static UaEnrolAuditorKey lift(RustBuffer);
    static RustBuffer lower(const UaEnrolAuditorKey &);
    static UaEnrolAuditorKey read(RustStream &);
    static void write(RustStream &, const UaEnrolAuditorKey &);
    static uint64_t allocation_size(const UaEnrolAuditorKey &);
};

struct FfiConverterTypeUaExecuteRate {
    static UaExecuteRate lift(RustBuffer);
    static RustBuffer lower(const UaExecuteRate &);
    static UaExecuteRate read(RustStream &);
    static void write(RustStream &, const UaExecuteRate &);
    static uint64_t allocation_size(const UaExecuteRate &);
};

struct FfiConverterTypeUaForceTransfer {
    static UaForceTransfer lift(RustBuffer);
    static RustBuffer lower(const UaForceTransfer &);
    static UaForceTransfer read(RustStream &);
    static void write(RustStream &, const UaForceTransfer &);
    static uint64_t allocation_size(const UaForceTransfer &);
};

struct FfiConverterTypeUaFreeze {
    static UaFreeze lift(RustBuffer);
    static RustBuffer lower(const UaFreeze &);
    static UaFreeze read(RustStream &);
    static void write(RustStream &, const UaFreeze &);
    static uint64_t allocation_size(const UaFreeze &);
};

struct FfiConverterTypeUaGrantRole {
    static UaGrantRole lift(RustBuffer);
    static RustBuffer lower(const UaGrantRole &);
    static UaGrantRole read(RustStream &);
    static void write(RustStream &, const UaGrantRole &);
    static uint64_t allocation_size(const UaGrantRole &);
};

struct FfiConverterTypeUaLine {
    static UaLine lift(RustBuffer);
    static RustBuffer lower(const UaLine &);
    static UaLine read(RustStream &);
    static void write(RustStream &, const UaLine &);
    static uint64_t allocation_size(const UaLine &);
};

struct FfiConverterTypeUaMint {
    static UaMint lift(RustBuffer);
    static RustBuffer lower(const UaMint &);
    static UaMint read(RustStream &);
    static void write(RustStream &, const UaMint &);
    static uint64_t allocation_size(const UaMint &);
};

struct FfiConverterTypeUaMintToUA {
    static UaMintToUa lift(RustBuffer);
    static RustBuffer lower(const UaMintToUa &);
    static UaMintToUa read(RustStream &);
    static void write(RustStream &, const UaMintToUa &);
    static uint64_t allocation_size(const UaMintToUa &);
};

struct FfiConverterTypeUaOperatorTransfer {
    static UaOperatorTransfer lift(RustBuffer);
    static RustBuffer lower(const UaOperatorTransfer &);
    static UaOperatorTransfer read(RustStream &);
    static void write(RustStream &, const UaOperatorTransfer &);
    static uint64_t allocation_size(const UaOperatorTransfer &);
};

struct FfiConverterTypeUaPause {
    static UaPause lift(RustBuffer);
    static RustBuffer lower(const UaPause &);
    static UaPause read(RustStream &);
    static void write(RustStream &, const UaPause &);
    static uint64_t allocation_size(const UaPause &);
};

struct FfiConverterTypeUaPqzCancelVerifier {
    static UaPqzCancelVerifier lift(RustBuffer);
    static RustBuffer lower(const UaPqzCancelVerifier &);
    static UaPqzCancelVerifier read(RustStream &);
    static void write(RustStream &, const UaPqzCancelVerifier &);
    static uint64_t allocation_size(const UaPqzCancelVerifier &);
};

struct FfiConverterTypeUaPqzRevokeVerifier {
    static UaPqzRevokeVerifier lift(RustBuffer);
    static RustBuffer lower(const UaPqzRevokeVerifier &);
    static UaPqzRevokeVerifier read(RustStream &);
    static void write(RustStream &, const UaPqzRevokeVerifier &);
    static uint64_t allocation_size(const UaPqzRevokeVerifier &);
};

struct FfiConverterTypeUaPqzSetVerifier {
    static UaPqzSetVerifier lift(RustBuffer);
    static RustBuffer lower(const UaPqzSetVerifier &);
    static UaPqzSetVerifier read(RustStream &);
    static void write(RustStream &, const UaPqzSetVerifier &);
    static uint64_t allocation_size(const UaPqzSetVerifier &);
};

struct FfiConverterTypeUaProposeRate {
    static UaProposeRate lift(RustBuffer);
    static RustBuffer lower(const UaProposeRate &);
    static UaProposeRate read(RustStream &);
    static void write(RustStream &, const UaProposeRate &);
    static uint64_t allocation_size(const UaProposeRate &);
};

struct FfiConverterTypeUaPublishClassEnv {
    static UaPublishClassEnv lift(RustBuffer);
    static RustBuffer lower(const UaPublishClassEnv &);
    static UaPublishClassEnv read(RustStream &);
    static void write(RustStream &, const UaPublishClassEnv &);
    static uint64_t allocation_size(const UaPublishClassEnv &);
};

struct FfiConverterTypeUaPublishDexEnv {
    static UaPublishDexEnv lift(RustBuffer);
    static RustBuffer lower(const UaPublishDexEnv &);
    static UaPublishDexEnv read(RustStream &);
    static void write(RustStream &, const UaPublishDexEnv &);
    static uint64_t allocation_size(const UaPublishDexEnv &);
};

struct FfiConverterTypeUaPublishTokenEnv {
    static UaPublishTokenEnv lift(RustBuffer);
    static RustBuffer lower(const UaPublishTokenEnv &);
    static UaPublishTokenEnv read(RustStream &);
    static void write(RustStream &, const UaPublishTokenEnv &);
    static uint64_t allocation_size(const UaPublishTokenEnv &);
};

struct FfiConverterTypeUaRecordOrder {
    static UaRecordOrder lift(RustBuffer);
    static RustBuffer lower(const UaRecordOrder &);
    static UaRecordOrder read(RustStream &);
    static void write(RustStream &, const UaRecordOrder &);
    static uint64_t allocation_size(const UaRecordOrder &);
};

struct FfiConverterTypeUaRenounceAdmin {
    static UaRenounceAdmin lift(RustBuffer);
    static RustBuffer lower(const UaRenounceAdmin &);
    static UaRenounceAdmin read(RustStream &);
    static void write(RustStream &, const UaRenounceAdmin &);
    static uint64_t allocation_size(const UaRenounceAdmin &);
};

struct FfiConverterTypeUaRenounceRole {
    static UaRenounceRole lift(RustBuffer);
    static RustBuffer lower(const UaRenounceRole &);
    static UaRenounceRole read(RustStream &);
    static void write(RustStream &, const UaRenounceRole &);
    static uint64_t allocation_size(const UaRenounceRole &);
};

struct FfiConverterTypeUaRetireConfTaxClass {
    static UaRetireConfTaxClass lift(RustBuffer);
    static RustBuffer lower(const UaRetireConfTaxClass &);
    static UaRetireConfTaxClass read(RustStream &);
    static void write(RustStream &, const UaRetireConfTaxClass &);
    static uint64_t allocation_size(const UaRetireConfTaxClass &);
};

struct FfiConverterTypeUaRevokeApproval {
    static UaRevokeApproval lift(RustBuffer);
    static RustBuffer lower(const UaRevokeApproval &);
    static UaRevokeApproval read(RustStream &);
    static void write(RustStream &, const UaRevokeApproval &);
    static uint64_t allocation_size(const UaRevokeApproval &);
};

struct FfiConverterTypeUaRevokeOrder {
    static UaRevokeOrder lift(RustBuffer);
    static RustBuffer lower(const UaRevokeOrder &);
    static UaRevokeOrder read(RustStream &);
    static void write(RustStream &, const UaRevokeOrder &);
    static uint64_t allocation_size(const UaRevokeOrder &);
};

struct FfiConverterTypeUaRevokeRole {
    static UaRevokeRole lift(RustBuffer);
    static RustBuffer lower(const UaRevokeRole &);
    static UaRevokeRole read(RustStream &);
    static void write(RustStream &, const UaRevokeRole &);
    static uint64_t allocation_size(const UaRevokeRole &);
};

struct FfiConverterTypeUaSetAllowed {
    static UaSetAllowed lift(RustBuffer);
    static RustBuffer lower(const UaSetAllowed &);
    static UaSetAllowed read(RustStream &);
    static void write(RustStream &, const UaSetAllowed &);
    static uint64_t allocation_size(const UaSetAllowed &);
};

struct FfiConverterTypeUaSetAuditorKey {
    static UaSetAuditorKey lift(RustBuffer);
    static RustBuffer lower(const UaSetAuditorKey &);
    static UaSetAuditorKey read(RustStream &);
    static void write(RustStream &, const UaSetAuditorKey &);
    static uint64_t allocation_size(const UaSetAuditorKey &);
};

struct FfiConverterTypeUaSetAuditorUA {
    static UaSetAuditorUa lift(RustBuffer);
    static RustBuffer lower(const UaSetAuditorUa &);
    static UaSetAuditorUa read(RustStream &);
    static void write(RustStream &, const UaSetAuditorUa &);
    static uint64_t allocation_size(const UaSetAuditorUa &);
};

struct FfiConverterTypeUaSetChainEntries {
    static UaSetChainEntries lift(RustBuffer);
    static RustBuffer lower(const UaSetChainEntries &);
    static UaSetChainEntries read(RustStream &);
    static void write(RustStream &, const UaSetChainEntries &);
    static uint64_t allocation_size(const UaSetChainEntries &);
};

struct FfiConverterTypeUaSetClassKindEnabled {
    static UaSetClassKindEnabled lift(RustBuffer);
    static RustBuffer lower(const UaSetClassKindEnabled &);
    static UaSetClassKindEnabled read(RustStream &);
    static void write(RustStream &, const UaSetClassKindEnabled &);
    static uint64_t allocation_size(const UaSetClassKindEnabled &);
};

struct FfiConverterTypeUaSetCompliance {
    static UaSetCompliance lift(RustBuffer);
    static RustBuffer lower(const UaSetCompliance &);
    static UaSetCompliance read(RustStream &);
    static void write(RustStream &, const UaSetCompliance &);
    static uint64_t allocation_size(const UaSetCompliance &);
};

struct FfiConverterTypeUaSetConfFeeFloors {
    static UaSetConfFeeFloors lift(RustBuffer);
    static RustBuffer lower(const UaSetConfFeeFloors &);
    static UaSetConfFeeFloors read(RustStream &);
    static void write(RustStream &, const UaSetConfFeeFloors &);
    static uint64_t allocation_size(const UaSetConfFeeFloors &);
};

struct FfiConverterTypeUaSetConfMinAmt {
    static UaSetConfMinAmt lift(RustBuffer);
    static RustBuffer lower(const UaSetConfMinAmt &);
    static UaSetConfMinAmt read(RustStream &);
    static void write(RustStream &, const UaSetConfMinAmt &);
    static uint64_t allocation_size(const UaSetConfMinAmt &);
};

struct FfiConverterTypeUaSetConfTaxAccount {
    static UaSetConfTaxAccount lift(RustBuffer);
    static RustBuffer lower(const UaSetConfTaxAccount &);
    static UaSetConfTaxAccount read(RustStream &);
    static void write(RustStream &, const UaSetConfTaxAccount &);
    static uint64_t allocation_size(const UaSetConfTaxAccount &);
};

struct FfiConverterTypeUaSetConfTaxClass {
    static UaSetConfTaxClass lift(RustBuffer);
    static RustBuffer lower(const UaSetConfTaxClass &);
    static UaSetConfTaxClass read(RustStream &);
    static void write(RustStream &, const UaSetConfTaxClass &);
    static uint64_t allocation_size(const UaSetConfTaxClass &);
};

struct FfiConverterTypeUaSetDenied {
    static UaSetDenied lift(RustBuffer);
    static RustBuffer lower(const UaSetDenied &);
    static UaSetDenied read(RustStream &);
    static void write(RustStream &, const UaSetDenied &);
    static uint64_t allocation_size(const UaSetDenied &);
};

struct FfiConverterTypeUaSetExchangeTarget {
    static UaSetExchangeTarget lift(RustBuffer);
    static RustBuffer lower(const UaSetExchangeTarget &);
    static UaSetExchangeTarget read(RustStream &);
    static void write(RustStream &, const UaSetExchangeTarget &);
    static uint64_t allocation_size(const UaSetExchangeTarget &);
};

struct FfiConverterTypeUaSetFeeSplit {
    static UaSetFeeSplit lift(RustBuffer);
    static RustBuffer lower(const UaSetFeeSplit &);
    static UaSetFeeSplit read(RustStream &);
    static void write(RustStream &, const UaSetFeeSplit &);
    static uint64_t allocation_size(const UaSetFeeSplit &);
};

struct FfiConverterTypeUaSetGrant {
    static UaSetGrant lift(RustBuffer);
    static RustBuffer lower(const UaSetGrant &);
    static UaSetGrant read(RustStream &);
    static void write(RustStream &, const UaSetGrant &);
    static uint64_t allocation_size(const UaSetGrant &);
};

struct FfiConverterTypeUaSetGroupAuditor {
    static UaSetGroupAuditor lift(RustBuffer);
    static RustBuffer lower(const UaSetGroupAuditor &);
    static UaSetGroupAuditor read(RustStream &);
    static void write(RustStream &, const UaSetGroupAuditor &);
    static uint64_t allocation_size(const UaSetGroupAuditor &);
};

struct FfiConverterTypeUaSetKycProvider {
    static UaSetKycProvider lift(RustBuffer);
    static RustBuffer lower(const UaSetKycProvider &);
    static UaSetKycProvider read(RustStream &);
    static void write(RustStream &, const UaSetKycProvider &);
    static uint64_t allocation_size(const UaSetKycProvider &);
};

struct FfiConverterTypeUaSetListedOnly {
    static UaSetListedOnly lift(RustBuffer);
    static RustBuffer lower(const UaSetListedOnly &);
    static UaSetListedOnly read(RustStream &);
    static void write(RustStream &, const UaSetListedOnly &);
    static uint64_t allocation_size(const UaSetListedOnly &);
};

struct FfiConverterTypeUaSetMarket {
    static UaSetMarket lift(RustBuffer);
    static RustBuffer lower(const UaSetMarket &);
    static UaSetMarket read(RustStream &);
    static void write(RustStream &, const UaSetMarket &);
    static uint64_t allocation_size(const UaSetMarket &);
};

struct FfiConverterTypeUaSetMaxSupply {
    static UaSetMaxSupply lift(RustBuffer);
    static RustBuffer lower(const UaSetMaxSupply &);
    static UaSetMaxSupply read(RustStream &);
    static void write(RustStream &, const UaSetMaxSupply &);
    static uint64_t allocation_size(const UaSetMaxSupply &);
};

struct FfiConverterTypeUaSetMaxWrapSupply {
    static UaSetMaxWrapSupply lift(RustBuffer);
    static RustBuffer lower(const UaSetMaxWrapSupply &);
    static UaSetMaxWrapSupply read(RustStream &);
    static void write(RustStream &, const UaSetMaxWrapSupply &);
    static uint64_t allocation_size(const UaSetMaxWrapSupply &);
};

struct FfiConverterTypeUaSetProofStore {
    static UaSetProofStore lift(RustBuffer);
    static RustBuffer lower(const UaSetProofStore &);
    static UaSetProofStore read(RustStream &);
    static void write(RustStream &, const UaSetProofStore &);
    static uint64_t allocation_size(const UaSetProofStore &);
};

struct FfiConverterTypeUaSetTaxAccountOf {
    static UaSetTaxAccountOf lift(RustBuffer);
    static RustBuffer lower(const UaSetTaxAccountOf &);
    static UaSetTaxAccountOf read(RustStream &);
    static void write(RustStream &, const UaSetTaxAccountOf &);
    static uint64_t allocation_size(const UaSetTaxAccountOf &);
};

struct FfiConverterTypeUaSetTaxRate {
    static UaSetTaxRate lift(RustBuffer);
    static RustBuffer lower(const UaSetTaxRate &);
    static UaSetTaxRate read(RustStream &);
    static void write(RustStream &, const UaSetTaxRate &);
    static uint64_t allocation_size(const UaSetTaxRate &);
};

struct FfiConverterTypeUaSetTaxRecipient {
    static UaSetTaxRecipient lift(RustBuffer);
    static RustBuffer lower(const UaSetTaxRecipient &);
    static UaSetTaxRecipient read(RustStream &);
    static void write(RustStream &, const UaSetTaxRecipient &);
    static uint64_t allocation_size(const UaSetTaxRecipient &);
};

struct FfiConverterTypeUaSetTokenKindEnabled {
    static UaSetTokenKindEnabled lift(RustBuffer);
    static RustBuffer lower(const UaSetTokenKindEnabled &);
    static UaSetTokenKindEnabled read(RustStream &);
    static void write(RustStream &, const UaSetTokenKindEnabled &);
    static uint64_t allocation_size(const UaSetTokenKindEnabled &);
};

struct FfiConverterTypeUaSetUaAuditor {
    static UaSetUaAuditor lift(RustBuffer);
    static RustBuffer lower(const UaSetUaAuditor &);
    static UaSetUaAuditor read(RustStream &);
    static void write(RustStream &, const UaSetUaAuditor &);
    static uint64_t allocation_size(const UaSetUaAuditor &);
};

struct FfiConverterTypeUaSetUaAuditorGroup {
    static UaSetUaAuditorGroup lift(RustBuffer);
    static RustBuffer lower(const UaSetUaAuditorGroup &);
    static UaSetUaAuditorGroup read(RustStream &);
    static void write(RustStream &, const UaSetUaAuditorGroup &);
    static uint64_t allocation_size(const UaSetUaAuditorGroup &);
};

struct FfiConverterTypeUaSetVerifierFee {
    static UaSetVerifierFee lift(RustBuffer);
    static RustBuffer lower(const UaSetVerifierFee &);
    static UaSetVerifierFee read(RustStream &);
    static void write(RustStream &, const UaSetVerifierFee &);
    static uint64_t allocation_size(const UaSetVerifierFee &);
};

struct FfiConverterTypeUaSetWrapLimits {
    static UaSetWrapLimits lift(RustBuffer);
    static RustBuffer lower(const UaSetWrapLimits &);
    static UaSetWrapLimits read(RustStream &);
    static void write(RustStream &, const UaSetWrapLimits &);
    static uint64_t allocation_size(const UaSetWrapLimits &);
};

struct FfiConverterTypeUaSetWrapMember {
    static UaSetWrapMember lift(RustBuffer);
    static RustBuffer lower(const UaSetWrapMember &);
    static UaSetWrapMember read(RustStream &);
    static void write(RustStream &, const UaSetWrapMember &);
    static uint64_t allocation_size(const UaSetWrapMember &);
};

struct FfiConverterTypeUaTransferAdmin {
    static UaTransferAdmin lift(RustBuffer);
    static RustBuffer lower(const UaTransferAdmin &);
    static UaTransferAdmin read(RustStream &);
    static void write(RustStream &, const UaTransferAdmin &);
    static uint64_t allocation_size(const UaTransferAdmin &);
};

struct FfiConverterTypeUaUnfreeze {
    static UaUnfreeze lift(RustBuffer);
    static RustBuffer lower(const UaUnfreeze &);
    static UaUnfreeze read(RustStream &);
    static void write(RustStream &, const UaUnfreeze &);
    static uint64_t allocation_size(const UaUnfreeze &);
};

struct FfiConverterTypeUaUnpause {
    static UaUnpause lift(RustBuffer);
    static RustBuffer lower(const UaUnpause &);
    static UaUnpause read(RustStream &);
    static void write(RustStream &, const UaUnpause &);
    static uint64_t allocation_size(const UaUnpause &);
};

struct FfiConverterTypeUnsignedWrite {
    static UnsignedWrite lift(RustBuffer);
    static RustBuffer lower(const UnsignedWrite &);
    static UnsignedWrite read(RustStream &);
    static void write(RustStream &, const UnsignedWrite &);
    static uint64_t allocation_size(const UnsignedWrite &);
};

struct FfiConverterTypeUnwrap {
    static Unwrap lift(RustBuffer);
    static RustBuffer lower(const Unwrap &);
    static Unwrap read(RustStream &);
    static void write(RustStream &, const Unwrap &);
    static uint64_t allocation_size(const Unwrap &);
};

struct FfiConverterTypeUnwrapLeg {
    static UnwrapLeg lift(RustBuffer);
    static RustBuffer lower(const UnwrapLeg &);
    static UnwrapLeg read(RustStream &);
    static void write(RustStream &, const UnwrapLeg &);
    static uint64_t allocation_size(const UnwrapLeg &);
};

struct FfiConverterTypeUnwrapToUa {
    static UnwrapToUa lift(RustBuffer);
    static RustBuffer lower(const UnwrapToUa &);
    static UnwrapToUa read(RustStream &);
    static void write(RustStream &, const UnwrapToUa &);
    static uint64_t allocation_size(const UnwrapToUa &);
};

struct FfiConverterTypeUpdateMsig {
    static UpdateMsig lift(RustBuffer);
    static RustBuffer lower(const UpdateMsig &);
    static UpdateMsig read(RustStream &);
    static void write(RustStream &, const UpdateMsig &);
    static uint64_t allocation_size(const UpdateMsig &);
};

struct FfiConverterTypeUserProfileInfo {
    static UserProfileInfo lift(RustBuffer);
    static RustBuffer lower(const UserProfileInfo &);
    static UserProfileInfo read(RustStream &);
    static void write(RustStream &, const UserProfileInfo &);
    static uint64_t allocation_size(const UserProfileInfo &);
};

struct FfiConverterTypeWebAuthnArgs {
    static WebAuthnArgs lift(RustBuffer);
    static RustBuffer lower(const WebAuthnArgs &);
    static WebAuthnArgs read(RustStream &);
    static void write(RustStream &, const WebAuthnArgs &);
    static uint64_t allocation_size(const WebAuthnArgs &);
};

struct FfiConverterTypeWrap {
    static Wrap lift(RustBuffer);
    static RustBuffer lower(const Wrap &);
    static Wrap read(RustStream &);
    static void write(RustStream &, const Wrap &);
    static uint64_t allocation_size(const Wrap &);
};

struct FfiConverterTypeWrapLeg {
    static WrapLeg lift(RustBuffer);
    static RustBuffer lower(const WrapLeg &);
    static WrapLeg read(RustStream &);
    static void write(RustStream &, const WrapLeg &);
    static uint64_t allocation_size(const WrapLeg &);
};

struct FfiConverterTypeWrapOrder {
    static WrapOrder lift(RustBuffer);
    static RustBuffer lower(const WrapOrder &);
    static WrapOrder read(RustStream &);
    static void write(RustStream &, const WrapOrder &);
    static uint64_t allocation_size(const WrapOrder &);
};

struct FfiConverterTypeWrapOrderTerms {
    static WrapOrderTerms lift(RustBuffer);
    static RustBuffer lower(const WrapOrderTerms &);
    static WrapOrderTerms read(RustStream &);
    static void write(RustStream &, const WrapOrderTerms &);
    static uint64_t allocation_size(const WrapOrderTerms &);
};

struct FfiConverterTypeWrapToUa {
    static WrapToUa lift(RustBuffer);
    static RustBuffer lower(const WrapToUa &);
    static WrapToUa read(RustStream &);
    static void write(RustStream &, const WrapToUa &);
    static uint64_t allocation_size(const WrapToUa &);
};

struct FfiConverterTypeZetherAnonAspLists {
    static ZetherAnonAspLists lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonAspLists &);
    static ZetherAnonAspLists read(RustStream &);
    static void write(RustStream &, const ZetherAnonAspLists &);
    static uint64_t allocation_size(const ZetherAnonAspLists &);
};

struct FfiConverterTypeZetherAnonAttempt {
    static ZetherAnonAttempt lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonAttempt &);
    static ZetherAnonAttempt read(RustStream &);
    static void write(RustStream &, const ZetherAnonAttempt &);
    static uint64_t allocation_size(const ZetherAnonAttempt &);
};

struct FfiConverterTypeZetherAnonAudit {
    static ZetherAnonAudit lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonAudit &);
    static ZetherAnonAudit read(RustStream &);
    static void write(RustStream &, const ZetherAnonAudit &);
    static uint64_t allocation_size(const ZetherAnonAudit &);
};

struct FfiConverterTypeZetherAnonAuditDeposit {
    static ZetherAnonAuditDeposit lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonAuditDeposit &);
    static ZetherAnonAuditDeposit read(RustStream &);
    static void write(RustStream &, const ZetherAnonAuditDeposit &);
    static uint64_t allocation_size(const ZetherAnonAuditDeposit &);
};

struct FfiConverterTypeZetherAnonAuditLegValue {
    static ZetherAnonAuditLegValue lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonAuditLegValue &);
    static ZetherAnonAuditLegValue read(RustStream &);
    static void write(RustStream &, const ZetherAnonAuditLegValue &);
    static uint64_t allocation_size(const ZetherAnonAuditLegValue &);
};

struct FfiConverterTypeZetherAnonAuditRequest {
    static ZetherAnonAuditRequest lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonAuditRequest &);
    static ZetherAnonAuditRequest read(RustStream &);
    static void write(RustStream &, const ZetherAnonAuditRequest &);
    static uint64_t allocation_size(const ZetherAnonAuditRequest &);
};

struct FfiConverterTypeZetherAnonAuditSpend {
    static ZetherAnonAuditSpend lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonAuditSpend &);
    static ZetherAnonAuditSpend read(RustStream &);
    static void write(RustStream &, const ZetherAnonAuditSpend &);
    static uint64_t allocation_size(const ZetherAnonAuditSpend &);
};

struct FfiConverterTypeZetherAnonCredit {
    static ZetherAnonCredit lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonCredit &);
    static ZetherAnonCredit read(RustStream &);
    static void write(RustStream &, const ZetherAnonCredit &);
    static uint64_t allocation_size(const ZetherAnonCredit &);
};

struct FfiConverterTypeZetherAnonCustody {
    static ZetherAnonCustody lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonCustody &);
    static ZetherAnonCustody read(RustStream &);
    static void write(RustStream &, const ZetherAnonCustody &);
    static uint64_t allocation_size(const ZetherAnonCustody &);
};

struct FfiConverterTypeZetherAnonCustodyAttest {
    static ZetherAnonCustodyAttest lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonCustodyAttest &);
    static ZetherAnonCustodyAttest read(RustStream &);
    static void write(RustStream &, const ZetherAnonCustodyAttest &);
    static uint64_t allocation_size(const ZetherAnonCustodyAttest &);
};

struct FfiConverterTypeZetherAnonCustodyAttestation {
    static ZetherAnonCustodyAttestation lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonCustodyAttestation &);
    static ZetherAnonCustodyAttestation read(RustStream &);
    static void write(RustStream &, const ZetherAnonCustodyAttestation &);
    static uint64_t allocation_size(const ZetherAnonCustodyAttestation &);
};

struct FfiConverterTypeZetherAnonCustodyAttested {
    static ZetherAnonCustodyAttested lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonCustodyAttested &);
    static ZetherAnonCustodyAttested read(RustStream &);
    static void write(RustStream &, const ZetherAnonCustodyAttested &);
    static uint64_t allocation_size(const ZetherAnonCustodyAttested &);
};

struct FfiConverterTypeZetherAnonCustodyCheck {
    static ZetherAnonCustodyCheck lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonCustodyCheck &);
    static ZetherAnonCustodyCheck read(RustStream &);
    static void write(RustStream &, const ZetherAnonCustodyCheck &);
    static uint64_t allocation_size(const ZetherAnonCustodyCheck &);
};

struct FfiConverterTypeZetherAnonCustodyDeposit {
    static ZetherAnonCustodyDeposit lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonCustodyDeposit &);
    static ZetherAnonCustodyDeposit read(RustStream &);
    static void write(RustStream &, const ZetherAnonCustodyDeposit &);
    static uint64_t allocation_size(const ZetherAnonCustodyDeposit &);
};

struct FfiConverterTypeZetherAnonDelivery {
    static ZetherAnonDelivery lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonDelivery &);
    static ZetherAnonDelivery read(RustStream &);
    static void write(RustStream &, const ZetherAnonDelivery &);
    static uint64_t allocation_size(const ZetherAnonDelivery &);
};

struct FfiConverterTypeZetherAnonDepositHidden {
    static ZetherAnonDepositHidden lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonDepositHidden &);
    static ZetherAnonDepositHidden read(RustStream &);
    static void write(RustStream &, const ZetherAnonDepositHidden &);
    static uint64_t allocation_size(const ZetherAnonDepositHidden &);
};

struct FfiConverterTypeZetherAnonDepositPublic {
    static ZetherAnonDepositPublic lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonDepositPublic &);
    static ZetherAnonDepositPublic read(RustStream &);
    static void write(RustStream &, const ZetherAnonDepositPublic &);
    static uint64_t allocation_size(const ZetherAnonDepositPublic &);
};

struct FfiConverterTypeZetherAnonExclude {
    static ZetherAnonExclude lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonExclude &);
    static ZetherAnonExclude read(RustStream &);
    static void write(RustStream &, const ZetherAnonExclude &);
    static uint64_t allocation_size(const ZetherAnonExclude &);
};

struct FfiConverterTypeZetherAnonGroupDeposit {
    static ZetherAnonGroupDeposit lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonGroupDeposit &);
    static ZetherAnonGroupDeposit read(RustStream &);
    static void write(RustStream &, const ZetherAnonGroupDeposit &);
    static uint64_t allocation_size(const ZetherAnonGroupDeposit &);
};

struct FfiConverterTypeZetherAnonNote {
    static ZetherAnonNote lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonNote &);
    static ZetherAnonNote read(RustStream &);
    static void write(RustStream &, const ZetherAnonNote &);
    static uint64_t allocation_size(const ZetherAnonNote &);
};

struct FfiConverterTypeZetherAnonNotes {
    static ZetherAnonNotes lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonNotes &);
    static ZetherAnonNotes read(RustStream &);
    static void write(RustStream &, const ZetherAnonNotes &);
    static uint64_t allocation_size(const ZetherAnonNotes &);
};

struct FfiConverterTypeZetherAnonRagequit {
    static ZetherAnonRagequit lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonRagequit &);
    static ZetherAnonRagequit read(RustStream &);
    static void write(RustStream &, const ZetherAnonRagequit &);
    static uint64_t allocation_size(const ZetherAnonRagequit &);
};

struct FfiConverterTypeZetherAnonRagequitHandoff {
    static ZetherAnonRagequitHandoff lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonRagequitHandoff &);
    static ZetherAnonRagequitHandoff read(RustStream &);
    static void write(RustStream &, const ZetherAnonRagequitHandoff &);
    static uint64_t allocation_size(const ZetherAnonRagequitHandoff &);
};

struct FfiConverterTypeZetherAnonRagequitProve {
    static ZetherAnonRagequitProve lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonRagequitProve &);
    static ZetherAnonRagequitProve read(RustStream &);
    static void write(RustStream &, const ZetherAnonRagequitProve &);
    static uint64_t allocation_size(const ZetherAnonRagequitProve &);
};

struct FfiConverterTypeZetherAnonRagequitSign {
    static ZetherAnonRagequitSign lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonRagequitSign &);
    static ZetherAnonRagequitSign read(RustStream &);
    static void write(RustStream &, const ZetherAnonRagequitSign &);
    static uint64_t allocation_size(const ZetherAnonRagequitSign &);
};

struct FfiConverterTypeZetherAnonRagequitTerms {
    static ZetherAnonRagequitTerms lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonRagequitTerms &);
    static ZetherAnonRagequitTerms read(RustStream &);
    static void write(RustStream &, const ZetherAnonRagequitTerms &);
    static uint64_t allocation_size(const ZetherAnonRagequitTerms &);
};

struct FfiConverterTypeZetherAnonReference {
    static ZetherAnonReference lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonReference &);
    static ZetherAnonReference read(RustStream &);
    static void write(RustStream &, const ZetherAnonReference &);
    static uint64_t allocation_size(const ZetherAnonReference &);
};

struct FfiConverterTypeZetherAnonRelayer {
    static ZetherAnonRelayer lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonRelayer &);
    static ZetherAnonRelayer read(RustStream &);
    static void write(RustStream &, const ZetherAnonRelayer &);
    static uint64_t allocation_size(const ZetherAnonRelayer &);
};

struct FfiConverterTypeZetherAnonScanRequest {
    static ZetherAnonScanRequest lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonScanRequest &);
    static ZetherAnonScanRequest read(RustStream &);
    static void write(RustStream &, const ZetherAnonScanRequest &);
    static uint64_t allocation_size(const ZetherAnonScanRequest &);
};

struct FfiConverterTypeZetherAnonSetAspRoot {
    static ZetherAnonSetAspRoot lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonSetAspRoot &);
    static ZetherAnonSetAspRoot read(RustStream &);
    static void write(RustStream &, const ZetherAnonSetAspRoot &);
    static uint64_t allocation_size(const ZetherAnonSetAspRoot &);
};

struct FfiConverterTypeZetherAnonTaxCredit {
    static ZetherAnonTaxCredit lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonTaxCredit &);
    static ZetherAnonTaxCredit read(RustStream &);
    static void write(RustStream &, const ZetherAnonTaxCredit &);
    static uint64_t allocation_size(const ZetherAnonTaxCredit &);
};

struct FfiConverterTypeZetherAnonTaxDetail {
    static ZetherAnonTaxDetail lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonTaxDetail &);
    static ZetherAnonTaxDetail read(RustStream &);
    static void write(RustStream &, const ZetherAnonTaxDetail &);
    static uint64_t allocation_size(const ZetherAnonTaxDetail &);
};

struct FfiConverterTypeZetherAnonTaxPay {
    static ZetherAnonTaxPay lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonTaxPay &);
    static ZetherAnonTaxPay read(RustStream &);
    static void write(RustStream &, const ZetherAnonTaxPay &);
    static uint64_t allocation_size(const ZetherAnonTaxPay &);
};

struct FfiConverterTypeZetherAnonTaxPayment {
    static ZetherAnonTaxPayment lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonTaxPayment &);
    static ZetherAnonTaxPayment read(RustStream &);
    static void write(RustStream &, const ZetherAnonTaxPayment &);
    static uint64_t allocation_size(const ZetherAnonTaxPayment &);
};

struct FfiConverterTypeZetherAnonVersion {
    static ZetherAnonVersion lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonVersion &);
    static ZetherAnonVersion read(RustStream &);
    static void write(RustStream &, const ZetherAnonVersion &);
    static uint64_t allocation_size(const ZetherAnonVersion &);
};

struct FfiConverterTypeZetherAnonVersions {
    static ZetherAnonVersions lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonVersions &);
    static ZetherAnonVersions read(RustStream &);
    static void write(RustStream &, const ZetherAnonVersions &);
    static uint64_t allocation_size(const ZetherAnonVersions &);
};

struct FfiConverterTypeZetherAnonViewExport {
    static ZetherAnonViewExport lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonViewExport &);
    static ZetherAnonViewExport read(RustStream &);
    static void write(RustStream &, const ZetherAnonViewExport &);
    static uint64_t allocation_size(const ZetherAnonViewExport &);
};

struct FfiConverterTypeZetherAnonViewImport {
    static ZetherAnonViewImport lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonViewImport &);
    static ZetherAnonViewImport read(RustStream &);
    static void write(RustStream &, const ZetherAnonViewImport &);
    static uint64_t allocation_size(const ZetherAnonViewImport &);
};

struct FfiConverterTypeZetherAnonViewScope {
    static ZetherAnonViewScope lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonViewScope &);
    static ZetherAnonViewScope read(RustStream &);
    static void write(RustStream &, const ZetherAnonViewScope &);
    static uint64_t allocation_size(const ZetherAnonViewScope &);
};

struct FfiConverterTypeZetherAnonWithdraw {
    static ZetherAnonWithdraw lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonWithdraw &);
    static ZetherAnonWithdraw read(RustStream &);
    static void write(RustStream &, const ZetherAnonWithdraw &);
    static uint64_t allocation_size(const ZetherAnonWithdraw &);
};

struct FfiConverterTypeZetherAnonWithdrawHidden {
    static ZetherAnonWithdrawHidden lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonWithdrawHidden &);
    static ZetherAnonWithdrawHidden read(RustStream &);
    static void write(RustStream &, const ZetherAnonWithdrawHidden &);
    static uint64_t allocation_size(const ZetherAnonWithdrawHidden &);
};

struct FfiConverterTypeZetherAnonWithdrawState {
    static ZetherAnonWithdrawState lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonWithdrawState &);
    static ZetherAnonWithdrawState read(RustStream &);
    static void write(RustStream &, const ZetherAnonWithdrawState &);
    static uint64_t allocation_size(const ZetherAnonWithdrawState &);
};

struct FfiConverterTypeZetherAuditLeg {
    static ZetherAuditLeg lift(RustBuffer);
    static RustBuffer lower(const ZetherAuditLeg &);
    static ZetherAuditLeg read(RustStream &);
    static void write(RustStream &, const ZetherAuditLeg &);
    static uint64_t allocation_size(const ZetherAuditLeg &);
};

struct FfiConverterTypeZetherAuditRead {
    static ZetherAuditRead lift(RustBuffer);
    static RustBuffer lower(const ZetherAuditRead &);
    static ZetherAuditRead read(RustStream &);
    static void write(RustStream &, const ZetherAuditRead &);
    static uint64_t allocation_size(const ZetherAuditRead &);
};

struct FfiConverterTypeZetherAuditReadRequest {
    static ZetherAuditReadRequest lift(RustBuffer);
    static RustBuffer lower(const ZetherAuditReadRequest &);
    static ZetherAuditReadRequest read(RustStream &);
    static void write(RustStream &, const ZetherAuditReadRequest &);
    static uint64_t allocation_size(const ZetherAuditReadRequest &);
};

struct FfiConverterTypeZetherAuditTax {
    static ZetherAuditTax lift(RustBuffer);
    static RustBuffer lower(const ZetherAuditTax &);
    static ZetherAuditTax read(RustStream &);
    static void write(RustStream &, const ZetherAuditTax &);
    static uint64_t allocation_size(const ZetherAuditTax &);
};

struct FfiConverterTypeZetherBalance {
    static ZetherBalance lift(RustBuffer);
    static RustBuffer lower(const ZetherBalance &);
    static ZetherBalance read(RustStream &);
    static void write(RustStream &, const ZetherBalance &);
    static uint64_t allocation_size(const ZetherBalance &);
};

struct FfiConverterTypeZetherBalanceRequest {
    static ZetherBalanceRequest lift(RustBuffer);
    static RustBuffer lower(const ZetherBalanceRequest &);
    static ZetherBalanceRequest read(RustStream &);
    static void write(RustStream &, const ZetherBalanceRequest &);
    static uint64_t allocation_size(const ZetherBalanceRequest &);
};

struct FfiConverterTypeZetherHiddenFee {
    static ZetherHiddenFee lift(RustBuffer);
    static RustBuffer lower(const ZetherHiddenFee &);
    static ZetherHiddenFee read(RustStream &);
    static void write(RustStream &, const ZetherHiddenFee &);
    static uint64_t allocation_size(const ZetherHiddenFee &);
};

struct FfiConverterTypeZetherKeyInfo {
    static ZetherKeyInfo lift(RustBuffer);
    static RustBuffer lower(const ZetherKeyInfo &);
    static ZetherKeyInfo read(RustStream &);
    static void write(RustStream &, const ZetherKeyInfo &);
    static uint64_t allocation_size(const ZetherKeyInfo &);
};

struct FfiConverterTypeZetherLeg {
    static ZetherLeg lift(RustBuffer);
    static RustBuffer lower(const ZetherLeg &);
    static ZetherLeg read(RustStream &);
    static void write(RustStream &, const ZetherLeg &);
    static uint64_t allocation_size(const ZetherLeg &);
};

struct FfiConverterTypeZetherOwnerRollOver {
    static ZetherOwnerRollOver lift(RustBuffer);
    static RustBuffer lower(const ZetherOwnerRollOver &);
    static ZetherOwnerRollOver read(RustStream &);
    static void write(RustStream &, const ZetherOwnerRollOver &);
    static uint64_t allocation_size(const ZetherOwnerRollOver &);
};

struct FfiConverterTypeZetherOwnerSetMode {
    static ZetherOwnerSetMode lift(RustBuffer);
    static RustBuffer lower(const ZetherOwnerSetMode &);
    static ZetherOwnerSetMode read(RustStream &);
    static void write(RustStream &, const ZetherOwnerSetMode &);
    static uint64_t allocation_size(const ZetherOwnerSetMode &);
};

struct FfiConverterTypeZetherPaymentAuditor {
    static ZetherPaymentAuditor lift(RustBuffer);
    static RustBuffer lower(const ZetherPaymentAuditor &);
    static ZetherPaymentAuditor read(RustStream &);
    static void write(RustStream &, const ZetherPaymentAuditor &);
    static uint64_t allocation_size(const ZetherPaymentAuditor &);
};

struct FfiConverterTypeZetherPaymentAuditors {
    static ZetherPaymentAuditors lift(RustBuffer);
    static RustBuffer lower(const ZetherPaymentAuditors &);
    static ZetherPaymentAuditors read(RustStream &);
    static void write(RustStream &, const ZetherPaymentAuditors &);
    static uint64_t allocation_size(const ZetherPaymentAuditors &);
};

struct FfiConverterTypeZetherPoolRelease {
    static ZetherPoolRelease lift(RustBuffer);
    static RustBuffer lower(const ZetherPoolRelease &);
    static ZetherPoolRelease read(RustStream &);
    static void write(RustStream &, const ZetherPoolRelease &);
    static uint64_t allocation_size(const ZetherPoolRelease &);
};

struct FfiConverterTypeZetherReceived {
    static ZetherReceived lift(RustBuffer);
    static RustBuffer lower(const ZetherReceived &);
    static ZetherReceived read(RustStream &);
    static void write(RustStream &, const ZetherReceived &);
    static uint64_t allocation_size(const ZetherReceived &);
};

struct FfiConverterTypeZetherReceivedPage {
    static ZetherReceivedPage lift(RustBuffer);
    static RustBuffer lower(const ZetherReceivedPage &);
    static ZetherReceivedPage read(RustStream &);
    static void write(RustStream &, const ZetherReceivedPage &);
    static uint64_t allocation_size(const ZetherReceivedPage &);
};

struct FfiConverterTypeZetherRollOver {
    static ZetherRollOver lift(RustBuffer);
    static RustBuffer lower(const ZetherRollOver &);
    static ZetherRollOver read(RustStream &);
    static void write(RustStream &, const ZetherRollOver &);
    static uint64_t allocation_size(const ZetherRollOver &);
};

struct FfiConverterTypeZetherRollOverBatch {
    static ZetherRollOverBatch lift(RustBuffer);
    static RustBuffer lower(const ZetherRollOverBatch &);
    static ZetherRollOverBatch read(RustStream &);
    static void write(RustStream &, const ZetherRollOverBatch &);
    static uint64_t allocation_size(const ZetherRollOverBatch &);
};

struct FfiConverterTypeZetherSecondAuditor {
    static ZetherSecondAuditor lift(RustBuffer);
    static RustBuffer lower(const ZetherSecondAuditor &);
    static ZetherSecondAuditor read(RustStream &);
    static void write(RustStream &, const ZetherSecondAuditor &);
    static uint64_t allocation_size(const ZetherSecondAuditor &);
};

struct FfiConverterTypeZetherSecondAuditorCheckRequest {
    static ZetherSecondAuditorCheckRequest lift(RustBuffer);
    static RustBuffer lower(const ZetherSecondAuditorCheckRequest &);
    static ZetherSecondAuditorCheckRequest read(RustStream &);
    static void write(RustStream &, const ZetherSecondAuditorCheckRequest &);
    static uint64_t allocation_size(const ZetherSecondAuditorCheckRequest &);
};

struct FfiConverterTypeZetherSecondAuditorChecked {
    static ZetherSecondAuditorChecked lift(RustBuffer);
    static RustBuffer lower(const ZetherSecondAuditorChecked &);
    static ZetherSecondAuditorChecked read(RustStream &);
    static void write(RustStream &, const ZetherSecondAuditorChecked &);
    static uint64_t allocation_size(const ZetherSecondAuditorChecked &);
};

struct FfiConverterTypeZetherSecondAuditorDisclosure {
    static ZetherSecondAuditorDisclosure lift(RustBuffer);
    static RustBuffer lower(const ZetherSecondAuditorDisclosure &);
    static ZetherSecondAuditorDisclosure read(RustStream &);
    static void write(RustStream &, const ZetherSecondAuditorDisclosure &);
    static uint64_t allocation_size(const ZetherSecondAuditorDisclosure &);
};

struct FfiConverterTypeZetherSecondAuditorDisclosureRequest {
    static ZetherSecondAuditorDisclosureRequest lift(RustBuffer);
    static RustBuffer lower(const ZetherSecondAuditorDisclosureRequest &);
    static ZetherSecondAuditorDisclosureRequest read(RustStream &);
    static void write(RustStream &, const ZetherSecondAuditorDisclosureRequest &);
    static uint64_t allocation_size(const ZetherSecondAuditorDisclosureRequest &);
};

struct FfiConverterTypeZetherSecondAuditorEntry {
    static ZetherSecondAuditorEntry lift(RustBuffer);
    static RustBuffer lower(const ZetherSecondAuditorEntry &);
    static ZetherSecondAuditorEntry read(RustStream &);
    static void write(RustStream &, const ZetherSecondAuditorEntry &);
    static uint64_t allocation_size(const ZetherSecondAuditorEntry &);
};

struct FfiConverterTypeZetherSecondAuditorList {
    static ZetherSecondAuditorList lift(RustBuffer);
    static RustBuffer lower(const ZetherSecondAuditorList &);
    static ZetherSecondAuditorList read(RustStream &);
    static void write(RustStream &, const ZetherSecondAuditorList &);
    static uint64_t allocation_size(const ZetherSecondAuditorList &);
};

struct FfiConverterTypeZetherSecondAuditorListRequest {
    static ZetherSecondAuditorListRequest lift(RustBuffer);
    static RustBuffer lower(const ZetherSecondAuditorListRequest &);
    static ZetherSecondAuditorListRequest read(RustStream &);
    static void write(RustStream &, const ZetherSecondAuditorListRequest &);
    static uint64_t allocation_size(const ZetherSecondAuditorListRequest &);
};

struct FfiConverterTypeZetherSecondAuditorOf {
    static ZetherSecondAuditorOf lift(RustBuffer);
    static RustBuffer lower(const ZetherSecondAuditorOf &);
    static ZetherSecondAuditorOf read(RustStream &);
    static void write(RustStream &, const ZetherSecondAuditorOf &);
    static uint64_t allocation_size(const ZetherSecondAuditorOf &);
};

struct FfiConverterTypeZetherSecondAuditorPayer {
    static ZetherSecondAuditorPayer lift(RustBuffer);
    static RustBuffer lower(const ZetherSecondAuditorPayer &);
    static ZetherSecondAuditorPayer read(RustStream &);
    static void write(RustStream &, const ZetherSecondAuditorPayer &);
    static uint64_t allocation_size(const ZetherSecondAuditorPayer &);
};

struct FfiConverterTypeZetherSecondAuditorPlace {
    static ZetherSecondAuditorPlace lift(RustBuffer);
    static RustBuffer lower(const ZetherSecondAuditorPlace &);
    static ZetherSecondAuditorPlace read(RustStream &);
    static void write(RustStream &, const ZetherSecondAuditorPlace &);
    static uint64_t allocation_size(const ZetherSecondAuditorPlace &);
};

struct FfiConverterTypeZetherSecondAuditorRead {
    static ZetherSecondAuditorRead lift(RustBuffer);
    static RustBuffer lower(const ZetherSecondAuditorRead &);
    static ZetherSecondAuditorRead read(RustStream &);
    static void write(RustStream &, const ZetherSecondAuditorRead &);
    static uint64_t allocation_size(const ZetherSecondAuditorRead &);
};

struct FfiConverterTypeZetherSecondAuditorReadRequest {
    static ZetherSecondAuditorReadRequest lift(RustBuffer);
    static RustBuffer lower(const ZetherSecondAuditorReadRequest &);
    static ZetherSecondAuditorReadRequest read(RustStream &);
    static void write(RustStream &, const ZetherSecondAuditorReadRequest &);
    static uint64_t allocation_size(const ZetherSecondAuditorReadRequest &);
};

struct FfiConverterTypeZetherSecondReview {
    static ZetherSecondReview lift(RustBuffer);
    static RustBuffer lower(const ZetherSecondReview &);
    static ZetherSecondReview read(RustStream &);
    static void write(RustStream &, const ZetherSecondReview &);
    static uint64_t allocation_size(const ZetherSecondReview &);
};

struct FfiConverterTypeZetherShield {
    static ZetherShield lift(RustBuffer);
    static RustBuffer lower(const ZetherShield &);
    static ZetherShield read(RustStream &);
    static void write(RustStream &, const ZetherShield &);
    static uint64_t allocation_size(const ZetherShield &);
};

struct FfiConverterTypeZetherTaxChange {
    static ZetherTaxChange lift(RustBuffer);
    static RustBuffer lower(const ZetherTaxChange &);
    static ZetherTaxChange read(RustStream &);
    static void write(RustStream &, const ZetherTaxChange &);
    static uint64_t allocation_size(const ZetherTaxChange &);
};

struct FfiConverterTypeZetherTaxCredits {
    static ZetherTaxCredits lift(RustBuffer);
    static RustBuffer lower(const ZetherTaxCredits &);
    static ZetherTaxCredits read(RustStream &);
    static void write(RustStream &, const ZetherTaxCredits &);
    static uint64_t allocation_size(const ZetherTaxCredits &);
};

struct FfiConverterTypeZetherTaxCreditsRequest {
    static ZetherTaxCreditsRequest lift(RustBuffer);
    static RustBuffer lower(const ZetherTaxCreditsRequest &);
    static ZetherTaxCreditsRequest read(RustStream &);
    static void write(RustStream &, const ZetherTaxCreditsRequest &);
    static uint64_t allocation_size(const ZetherTaxCreditsRequest &);
};

struct FfiConverterTypeZetherTaxInvoiceRequest {
    static ZetherTaxInvoiceRequest lift(RustBuffer);
    static RustBuffer lower(const ZetherTaxInvoiceRequest &);
    static ZetherTaxInvoiceRequest read(RustStream &);
    static void write(RustStream &, const ZetherTaxInvoiceRequest &);
    static uint64_t allocation_size(const ZetherTaxInvoiceRequest &);
};

struct FfiConverterTypeZetherTaxMatch {
    static ZetherTaxMatch lift(RustBuffer);
    static RustBuffer lower(const ZetherTaxMatch &);
    static ZetherTaxMatch read(RustStream &);
    static void write(RustStream &, const ZetherTaxMatch &);
    static uint64_t allocation_size(const ZetherTaxMatch &);
};

struct FfiConverterTypeZetherTaxMeant {
    static ZetherTaxMeant lift(RustBuffer);
    static RustBuffer lower(const ZetherTaxMeant &);
    static ZetherTaxMeant read(RustStream &);
    static void write(RustStream &, const ZetherTaxMeant &);
    static uint64_t allocation_size(const ZetherTaxMeant &);
};

struct FfiConverterTypeZetherTaxPayment {
    static ZetherTaxPayment lift(RustBuffer);
    static RustBuffer lower(const ZetherTaxPayment &);
    static ZetherTaxPayment read(RustStream &);
    static void write(RustStream &, const ZetherTaxPayment &);
    static uint64_t allocation_size(const ZetherTaxPayment &);
};

struct FfiConverterTypeZetherTaxReceived {
    static ZetherTaxReceived lift(RustBuffer);
    static RustBuffer lower(const ZetherTaxReceived &);
    static ZetherTaxReceived read(RustStream &);
    static void write(RustStream &, const ZetherTaxReceived &);
    static uint64_t allocation_size(const ZetherTaxReceived &);
};

struct FfiConverterTypeZetherTaxReference {
    static ZetherTaxReference lift(RustBuffer);
    static RustBuffer lower(const ZetherTaxReference &);
    static ZetherTaxReference read(RustStream &);
    static void write(RustStream &, const ZetherTaxReference &);
    static uint64_t allocation_size(const ZetherTaxReference &);
};

struct FfiConverterTypeZetherTaxReview {
    static ZetherTaxReview lift(RustBuffer);
    static RustBuffer lower(const ZetherTaxReview &);
    static ZetherTaxReview read(RustStream &);
    static void write(RustStream &, const ZetherTaxReview &);
    static uint64_t allocation_size(const ZetherTaxReview &);
};

struct FfiConverterTypeZetherTaxSent {
    static ZetherTaxSent lift(RustBuffer);
    static RustBuffer lower(const ZetherTaxSent &);
    static ZetherTaxSent read(RustStream &);
    static void write(RustStream &, const ZetherTaxSent &);
    static uint64_t allocation_size(const ZetherTaxSent &);
};

struct FfiConverterTypeZetherTaxSentPayment {
    static ZetherTaxSentPayment lift(RustBuffer);
    static RustBuffer lower(const ZetherTaxSentPayment &);
    static ZetherTaxSentPayment read(RustStream &);
    static void write(RustStream &, const ZetherTaxSentPayment &);
    static uint64_t allocation_size(const ZetherTaxSentPayment &);
};

struct FfiConverterTypeZetherTaxSentRequest {
    static ZetherTaxSentRequest lift(RustBuffer);
    static RustBuffer lower(const ZetherTaxSentRequest &);
    static ZetherTaxSentRequest read(RustStream &);
    static void write(RustStream &, const ZetherTaxSentRequest &);
    static uint64_t allocation_size(const ZetherTaxSentRequest &);
};

struct FfiConverterTypeZetherTransfer {
    static ZetherTransfer lift(RustBuffer);
    static RustBuffer lower(const ZetherTransfer &);
    static ZetherTransfer read(RustStream &);
    static void write(RustStream &, const ZetherTransfer &);
    static uint64_t allocation_size(const ZetherTransfer &);
};

struct FfiConverterTypeZetherTransferMulti {
    static ZetherTransferMulti lift(RustBuffer);
    static RustBuffer lower(const ZetherTransferMulti &);
    static ZetherTransferMulti read(RustStream &);
    static void write(RustStream &, const ZetherTransferMulti &);
    static uint64_t allocation_size(const ZetherTransferMulti &);
};

struct FfiConverterTypeZetherUnshield {
    static ZetherUnshield lift(RustBuffer);
    static RustBuffer lower(const ZetherUnshield &);
    static ZetherUnshield read(RustStream &);
    static void write(RustStream &, const ZetherUnshield &);
    static uint64_t allocation_size(const ZetherUnshield &);
};

struct FfiConverterTypeZetherUnshieldUnwrap {
    static ZetherUnshieldUnwrap lift(RustBuffer);
    static RustBuffer lower(const ZetherUnshieldUnwrap &);
    static ZetherUnshieldUnwrap read(RustStream &);
    static void write(RustStream &, const ZetherUnshieldUnwrap &);
    static uint64_t allocation_size(const ZetherUnshieldUnwrap &);
};

struct FfiConverterTypeZetherWrapShield {
    static ZetherWrapShield lift(RustBuffer);
    static RustBuffer lower(const ZetherWrapShield &);
    static ZetherWrapShield read(RustStream &);
    static void write(RustStream &, const ZetherWrapShield &);
    static uint64_t allocation_size(const ZetherWrapShield &);
};
struct FfiConverterAccountRow {
    static AccountRow lift(RustBuffer);
    static RustBuffer lower(const AccountRow &);
    static AccountRow read(RustStream &);
    static void write(RustStream &, const AccountRow &);
    static uint64_t allocation_size(const AccountRow &);
};
struct FfiConverterAdminAct {
    static AdminAct lift(RustBuffer);
    static RustBuffer lower(const AdminAct &);
    static AdminAct read(RustStream &);
    static void write(RustStream &, const AdminAct &);
    static uint64_t allocation_size(const AdminAct &);
};
struct FfiConverterAnonExclusionValue {
    static AnonExclusionValue lift(RustBuffer);
    static RustBuffer lower(const AnonExclusionValue &);
    static AnonExclusionValue read(RustStream &);
    static void write(RustStream &, const AnonExclusionValue &);
    static uint64_t allocation_size(const AnonExclusionValue &);
};
struct FfiConverterAnonPayee {
    static AnonPayee lift(RustBuffer);
    static RustBuffer lower(const AnonPayee &);
    static AnonPayee read(RustStream &);
    static void write(RustStream &, const AnonPayee &);
    static uint64_t allocation_size(const AnonPayee &);
};
struct FfiConverterAnonReceiveCall {
    static AnonReceiveCall lift(RustBuffer);
    static RustBuffer lower(const AnonReceiveCall &);
    static AnonReceiveCall read(RustStream &);
    static void write(RustStream &, const AnonReceiveCall &);
    static uint64_t allocation_size(const AnonReceiveCall &);
};
struct FfiConverterAnonReceiveStep {
    static AnonReceiveStep lift(RustBuffer);
    static RustBuffer lower(const AnonReceiveStep &);
    static AnonReceiveStep read(RustStream &);
    static void write(RustStream &, const AnonReceiveStep &);
    static uint64_t allocation_size(const AnonReceiveStep &);
};
struct FfiConverterAnonReceiveTerm {
    static AnonReceiveTerm lift(RustBuffer);
    static RustBuffer lower(const AnonReceiveTerm &);
    static AnonReceiveTerm read(RustStream &);
    static void write(RustStream &, const AnonReceiveTerm &);
    static uint64_t allocation_size(const AnonReceiveTerm &);
};

struct FfiConverterAuthError {
    static std::shared_ptr<AuthError> lift(RustBuffer buf);
    static RustBuffer lower(const AuthError &);
    static std::shared_ptr<AuthError> read(RustStream &stream);
    static void write(RustStream &stream, const AuthError &);
    static uint64_t allocation_size(const AuthError &);
};
struct FfiConverterBasis {
    static Basis lift(RustBuffer);
    static RustBuffer lower(const Basis &);
    static Basis read(RustStream &);
    static void write(RustStream &, const Basis &);
    static uint64_t allocation_size(const Basis &);
};
struct FfiConverterClass {
    static Class lift(RustBuffer);
    static RustBuffer lower(const Class &);
    static Class read(RustStream &);
    static void write(RustStream &, const Class &);
    static uint64_t allocation_size(const Class &);
};
struct FfiConverterCredentialKind {
    static CredentialKind lift(RustBuffer);
    static RustBuffer lower(const CredentialKind &);
    static CredentialKind read(RustStream &);
    static void write(RustStream &, const CredentialKind &);
    static uint64_t allocation_size(const CredentialKind &);
};
struct FfiConverterDelaySentence {
    static DelaySentence lift(RustBuffer);
    static RustBuffer lower(const DelaySentence &);
    static DelaySentence read(RustStream &);
    static void write(RustStream &, const DelaySentence &);
    static uint64_t allocation_size(const DelaySentence &);
};
struct FfiConverterEndpointAuth {
    static EndpointAuth lift(RustBuffer);
    static RustBuffer lower(const EndpointAuth &);
    static EndpointAuth read(RustStream &);
    static void write(RustStream &, const EndpointAuth &);
    static uint64_t allocation_size(const EndpointAuth &);
};
struct FfiConverterEndpointList {
    static EndpointList lift(RustBuffer);
    static RustBuffer lower(const EndpointList &);
    static EndpointList read(RustStream &);
    static void write(RustStream &, const EndpointList &);
    static uint64_t allocation_size(const EndpointList &);
};
struct FfiConverterEvent {
    static Event lift(RustBuffer);
    static RustBuffer lower(const Event &);
    static Event read(RustStream &);
    static void write(RustStream &, const Event &);
    static uint64_t allocation_size(const Event &);
};
struct FfiConverterExecuteCall {
    static ExecuteCall lift(RustBuffer);
    static RustBuffer lower(const ExecuteCall &);
    static ExecuteCall read(RustStream &);
    static void write(RustStream &, const ExecuteCall &);
    static uint64_t allocation_size(const ExecuteCall &);
};
struct FfiConverterExportTarget {
    static ExportTarget lift(RustBuffer);
    static RustBuffer lower(const ExportTarget &);
    static ExportTarget read(RustStream &);
    static void write(RustStream &, const ExportTarget &);
    static uint64_t allocation_size(const ExportTarget &);
};
struct FfiConverterFamily {
    static Family lift(RustBuffer);
    static RustBuffer lower(const Family &);
    static Family read(RustStream &);
    static void write(RustStream &, const Family &);
    static uint64_t allocation_size(const Family &);
};
struct FfiConverterFamilyParams {
    static FamilyParams lift(RustBuffer);
    static RustBuffer lower(const FamilyParams &);
    static FamilyParams read(RustStream &);
    static void write(RustStream &, const FamilyParams &);
    static uint64_t allocation_size(const FamilyParams &);
};
struct FfiConverterFinality {
    static Finality lift(RustBuffer);
    static RustBuffer lower(const Finality &);
    static Finality read(RustStream &);
    static void write(RustStream &, const Finality &);
    static uint64_t allocation_size(const Finality &);
};
struct FfiConverterGasFrom {
    static GasFrom lift(RustBuffer);
    static RustBuffer lower(const GasFrom &);
    static GasFrom read(RustStream &);
    static void write(RustStream &, const GasFrom &);
    static uint64_t allocation_size(const GasFrom &);
};
struct FfiConverterHolderKind {
    static HolderKind lift(RustBuffer);
    static RustBuffer lower(const HolderKind &);
    static HolderKind read(RustStream &);
    static void write(RustStream &, const HolderKind &);
    static uint64_t allocation_size(const HolderKind &);
};
struct FfiConverterImportSource {
    static ImportSource lift(RustBuffer);
    static RustBuffer lower(const ImportSource &);
    static ImportSource read(RustStream &);
    static void write(RustStream &, const ImportSource &);
    static uint64_t allocation_size(const ImportSource &);
};
struct FfiConverterInFlight {
    static InFlight lift(RustBuffer);
    static RustBuffer lower(const InFlight &);
    static InFlight read(RustStream &);
    static void write(RustStream &, const InFlight &);
    static uint64_t allocation_size(const InFlight &);
};
struct FfiConverterInvoiceCarrier {
    static InvoiceCarrier lift(RustBuffer);
    static RustBuffer lower(const InvoiceCarrier &);
    static InvoiceCarrier read(RustStream &);
    static void write(RustStream &, const InvoiceCarrier &);
    static uint64_t allocation_size(const InvoiceCarrier &);
};
struct FfiConverterInvoiceSignature {
    static InvoiceSignature lift(RustBuffer);
    static RustBuffer lower(const InvoiceSignature &);
    static InvoiceSignature read(RustStream &);
    static void write(RustStream &, const InvoiceSignature &);
    static uint64_t allocation_size(const InvoiceSignature &);
};
struct FfiConverterInvoiceSigner {
    static InvoiceSigner lift(RustBuffer);
    static RustBuffer lower(const InvoiceSigner &);
    static InvoiceSigner read(RustStream &);
    static void write(RustStream &, const InvoiceSigner &);
    static uint64_t allocation_size(const InvoiceSigner &);
};
struct FfiConverterKeyRef {
    static KeyRef lift(RustBuffer);
    static RustBuffer lower(const KeyRef &);
    static KeyRef read(RustStream &);
    static void write(RustStream &, const KeyRef &);
    static uint64_t allocation_size(const KeyRef &);
};
struct FfiConverterL1Fee {
    static L1Fee lift(RustBuffer);
    static RustBuffer lower(const L1Fee &);
    static L1Fee read(RustStream &);
    static void write(RustStream &, const L1Fee &);
    static uint64_t allocation_size(const L1Fee &);
};
struct FfiConverterMsigSlotValue {
    static MsigSlotValue lift(RustBuffer);
    static RustBuffer lower(const MsigSlotValue &);
    static MsigSlotValue read(RustStream &);
    static void write(RustStream &, const MsigSlotValue &);
    static uint64_t allocation_size(const MsigSlotValue &);
};
struct FfiConverterNotNow {
    static NotNow lift(RustBuffer);
    static RustBuffer lower(const NotNow &);
    static NotNow read(RustStream &);
    static void write(RustStream &, const NotNow &);
    static uint64_t allocation_size(const NotNow &);
};
struct FfiConverterNotPossible {
    static NotPossible lift(RustBuffer);
    static RustBuffer lower(const NotPossible &);
    static NotPossible read(RustStream &);
    static void write(RustStream &, const NotPossible &);
    static uint64_t allocation_size(const NotPossible &);
};
struct FfiConverterOpState {
    static OpState lift(RustBuffer);
    static RustBuffer lower(const OpState &);
    static OpState read(RustStream &);
    static void write(RustStream &, const OpState &);
    static uint64_t allocation_size(const OpState &);
};
struct FfiConverterPayBody {
    static PayBody lift(RustBuffer);
    static RustBuffer lower(const PayBody &);
    static PayBody read(RustStream &);
    static void write(RustStream &, const PayBody &);
    static uint64_t allocation_size(const PayBody &);
};
struct FfiConverterPolicy {
    static Policy lift(RustBuffer);
    static RustBuffer lower(const Policy &);
    static Policy read(RustStream &);
    static void write(RustStream &, const Policy &);
    static uint64_t allocation_size(const Policy &);
};
struct FfiConverterPqzAnonAmount {
    static PqzAnonAmount lift(RustBuffer);
    static RustBuffer lower(const PqzAnonAmount &);
    static PqzAnonAmount read(RustStream &);
    static void write(RustStream &, const PqzAnonAmount &);
    static uint64_t allocation_size(const PqzAnonAmount &);
};
struct FfiConverterPqzAnonApart {
    static PqzAnonApart lift(RustBuffer);
    static RustBuffer lower(const PqzAnonApart &);
    static PqzAnonApart read(RustStream &);
    static void write(RustStream &, const PqzAnonApart &);
    static uint64_t allocation_size(const PqzAnonApart &);
};
struct FfiConverterPqzAnonAuditAmount {
    static PqzAnonAuditAmount lift(RustBuffer);
    static RustBuffer lower(const PqzAnonAuditAmount &);
    static PqzAnonAuditAmount read(RustStream &);
    static void write(RustStream &, const PqzAnonAuditAmount &);
    static uint64_t allocation_size(const PqzAnonAuditAmount &);
};
struct FfiConverterPqzAnonAuditLink {
    static PqzAnonAuditLink lift(RustBuffer);
    static RustBuffer lower(const PqzAnonAuditLink &);
    static PqzAnonAuditLink read(RustStream &);
    static void write(RustStream &, const PqzAnonAuditLink &);
    static uint64_t allocation_size(const PqzAnonAuditLink &);
};
struct FfiConverterPqzAnonCarrier {
    static PqzAnonCarrier lift(RustBuffer);
    static RustBuffer lower(const PqzAnonCarrier &);
    static PqzAnonCarrier read(RustStream &);
    static void write(RustStream &, const PqzAnonCarrier &);
    static uint64_t allocation_size(const PqzAnonCarrier &);
};
struct FfiConverterPqzAnonCustodian {
    static PqzAnonCustodian lift(RustBuffer);
    static RustBuffer lower(const PqzAnonCustodian &);
    static PqzAnonCustodian read(RustStream &);
    static void write(RustStream &, const PqzAnonCustodian &);
    static uint64_t allocation_size(const PqzAnonCustodian &);
};
struct FfiConverterPqzAnonCustodyRecord {
    static PqzAnonCustodyRecord lift(RustBuffer);
    static RustBuffer lower(const PqzAnonCustodyRecord &);
    static PqzAnonCustodyRecord read(RustStream &);
    static void write(RustStream &, const PqzAnonCustodyRecord &);
    static uint64_t allocation_size(const PqzAnonCustodyRecord &);
};
struct FfiConverterPqzAnonExit {
    static PqzAnonExit lift(RustBuffer);
    static RustBuffer lower(const PqzAnonExit &);
    static PqzAnonExit read(RustStream &);
    static void write(RustStream &, const PqzAnonExit &);
    static uint64_t allocation_size(const PqzAnonExit &);
};
struct FfiConverterPqzAnonLinkAgain {
    static PqzAnonLinkAgain lift(RustBuffer);
    static RustBuffer lower(const PqzAnonLinkAgain &);
    static PqzAnonLinkAgain read(RustStream &);
    static void write(RustStream &, const PqzAnonLinkAgain &);
    static uint64_t allocation_size(const PqzAnonLinkAgain &);
};
struct FfiConverterPqzAnonNoteChange {
    static PqzAnonNoteChange lift(RustBuffer);
    static RustBuffer lower(const PqzAnonNoteChange &);
    static PqzAnonNoteChange read(RustStream &);
    static void write(RustStream &, const PqzAnonNoteChange &);
    static uint64_t allocation_size(const PqzAnonNoteChange &);
};
struct FfiConverterPqzAnonNoteId {
    static PqzAnonNoteId lift(RustBuffer);
    static RustBuffer lower(const PqzAnonNoteId &);
    static PqzAnonNoteId read(RustStream &);
    static void write(RustStream &, const PqzAnonNoteId &);
    static uint64_t allocation_size(const PqzAnonNoteId &);
};
struct FfiConverterPqzAnonNoteState {
    static PqzAnonNoteState lift(RustBuffer);
    static RustBuffer lower(const PqzAnonNoteState &);
    static PqzAnonNoteState read(RustStream &);
    static void write(RustStream &, const PqzAnonNoteState &);
    static uint64_t allocation_size(const PqzAnonNoteState &);
};
struct FfiConverterPqzAnonOwed {
    static PqzAnonOwed lift(RustBuffer);
    static RustBuffer lower(const PqzAnonOwed &);
    static PqzAnonOwed read(RustStream &);
    static void write(RustStream &, const PqzAnonOwed &);
    static uint64_t allocation_size(const PqzAnonOwed &);
};
struct FfiConverterPqzAnonOwedBy {
    static PqzAnonOwedBy lift(RustBuffer);
    static RustBuffer lower(const PqzAnonOwedBy &);
    static PqzAnonOwedBy read(RustStream &);
    static void write(RustStream &, const PqzAnonOwedBy &);
    static uint64_t allocation_size(const PqzAnonOwedBy &);
};
struct FfiConverterPqzAnonOwedExit {
    static PqzAnonOwedExit lift(RustBuffer);
    static RustBuffer lower(const PqzAnonOwedExit &);
    static PqzAnonOwedExit read(RustStream &);
    static void write(RustStream &, const PqzAnonOwedExit &);
    static uint64_t allocation_size(const PqzAnonOwedExit &);
};
struct FfiConverterPqzAnonOwes {
    static PqzAnonOwes lift(RustBuffer);
    static RustBuffer lower(const PqzAnonOwes &);
    static PqzAnonOwes read(RustStream &);
    static void write(RustStream &, const PqzAnonOwes &);
    static uint64_t allocation_size(const PqzAnonOwes &);
};
struct FfiConverterPqzAnonOwnSteps {
    static PqzAnonOwnSteps lift(RustBuffer);
    static RustBuffer lower(const PqzAnonOwnSteps &);
    static PqzAnonOwnSteps read(RustStream &);
    static void write(RustStream &, const PqzAnonOwnSteps &);
    static uint64_t allocation_size(const PqzAnonOwnSteps &);
};
struct FfiConverterPqzAnonPayout {
    static PqzAnonPayout lift(RustBuffer);
    static RustBuffer lower(const PqzAnonPayout &);
    static PqzAnonPayout read(RustStream &);
    static void write(RustStream &, const PqzAnonPayout &);
    static uint64_t allocation_size(const PqzAnonPayout &);
};
struct FfiConverterPqzAnonStepTwo {
    static PqzAnonStepTwo lift(RustBuffer);
    static RustBuffer lower(const PqzAnonStepTwo &);
    static PqzAnonStepTwo read(RustStream &);
    static void write(RustStream &, const PqzAnonStepTwo &);
    static uint64_t allocation_size(const PqzAnonStepTwo &);
};
struct FfiConverterPqzAnonTaxNext {
    static PqzAnonTaxNext lift(RustBuffer);
    static RustBuffer lower(const PqzAnonTaxNext &);
    static PqzAnonTaxNext read(RustStream &);
    static void write(RustStream &, const PqzAnonTaxNext &);
    static uint64_t allocation_size(const PqzAnonTaxNext &);
};
struct FfiConverterPqzAnonTier {
    static PqzAnonTier lift(RustBuffer);
    static RustBuffer lower(const PqzAnonTier &);
    static PqzAnonTier read(RustStream &);
    static void write(RustStream &, const PqzAnonTier &);
    static uint64_t allocation_size(const PqzAnonTier &);
};
struct FfiConverterPqzAnonVersionUse {
    static PqzAnonVersionUse lift(RustBuffer);
    static RustBuffer lower(const PqzAnonVersionUse &);
    static PqzAnonVersionUse read(RustStream &);
    static void write(RustStream &, const PqzAnonVersionUse &);
    static uint64_t allocation_size(const PqzAnonVersionUse &);
};
struct FfiConverterPqzAuditEntry {
    static PqzAuditEntry lift(RustBuffer);
    static RustBuffer lower(const PqzAuditEntry &);
    static PqzAuditEntry read(RustStream &);
    static void write(RustStream &, const PqzAuditEntry &);
    static uint64_t allocation_size(const PqzAuditEntry &);
};
struct FfiConverterPqzAuditPaid {
    static PqzAuditPaid lift(RustBuffer);
    static RustBuffer lower(const PqzAuditPaid &);
    static PqzAuditPaid read(RustStream &);
    static void write(RustStream &, const PqzAuditPaid &);
    static uint64_t allocation_size(const PqzAuditPaid &);
};
struct FfiConverterPqzReceivedFrom {
    static PqzReceivedFrom lift(RustBuffer);
    static RustBuffer lower(const PqzReceivedFrom &);
    static PqzReceivedFrom read(RustStream &);
    static void write(RustStream &, const PqzReceivedFrom &);
    static uint64_t allocation_size(const PqzReceivedFrom &);
};
struct FfiConverterPqzSecondAuditorForm {
    static PqzSecondAuditorForm lift(RustBuffer);
    static RustBuffer lower(const PqzSecondAuditorForm &);
    static PqzSecondAuditorForm read(RustStream &);
    static void write(RustStream &, const PqzSecondAuditorForm &);
    static uint64_t allocation_size(const PqzSecondAuditorForm &);
};
struct FfiConverterPqzTaxPay {
    static PqzTaxPay lift(RustBuffer);
    static RustBuffer lower(const PqzTaxPay &);
    static PqzTaxPay read(RustStream &);
    static void write(RustStream &, const PqzTaxPay &);
    static uint64_t allocation_size(const PqzTaxPay &);
};
struct FfiConverterPqzTaxRole {
    static PqzTaxRole lift(RustBuffer);
    static RustBuffer lower(const PqzTaxRole &);
    static PqzTaxRole read(RustStream &);
    static void write(RustStream &, const PqzTaxRole &);
    static uint64_t allocation_size(const PqzTaxRole &);
};
struct FfiConverterPqzTaxSeal {
    static PqzTaxSeal lift(RustBuffer);
    static RustBuffer lower(const PqzTaxSeal &);
    static PqzTaxSeal read(RustStream &);
    static void write(RustStream &, const PqzTaxSeal &);
    static uint64_t allocation_size(const PqzTaxSeal &);
};
struct FfiConverterPqzUnread {
    static PqzUnread lift(RustBuffer);
    static RustBuffer lower(const PqzUnread &);
    static PqzUnread read(RustStream &);
    static void write(RustStream &, const PqzUnread &);
    static uint64_t allocation_size(const PqzUnread &);
};
struct FfiConverterPresence {
    static Presence lift(RustBuffer);
    static RustBuffer lower(const Presence &);
    static Presence read(RustStream &);
    static void write(RustStream &, const Presence &);
    static uint64_t allocation_size(const Presence &);
};
struct FfiConverterProfilePart {
    static ProfilePart lift(RustBuffer);
    static RustBuffer lower(const ProfilePart &);
    static ProfilePart read(RustStream &);
    static void write(RustStream &, const ProfilePart &);
    static uint64_t allocation_size(const ProfilePart &);
};
struct FfiConverterProfileUnlock {
    static ProfileUnlock lift(RustBuffer);
    static RustBuffer lower(const ProfileUnlock &);
    static ProfileUnlock read(RustStream &);
    static void write(RustStream &, const ProfileUnlock &);
    static uint64_t allocation_size(const ProfileUnlock &);
};
struct FfiConverterPublicWrapResult {
    static PublicWrapResult lift(RustBuffer);
    static RustBuffer lower(const PublicWrapResult &);
    static PublicWrapResult read(RustStream &);
    static void write(RustStream &, const PublicWrapResult &);
    static uint64_t allocation_size(const PublicWrapResult &);
};
struct FfiConverterPublicWrapWarning {
    static PublicWrapWarning lift(RustBuffer);
    static RustBuffer lower(const PublicWrapWarning &);
    static PublicWrapWarning read(RustStream &);
    static void write(RustStream &, const PublicWrapWarning &);
    static uint64_t allocation_size(const PublicWrapWarning &);
};
struct FfiConverterRescueOp {
    static RescueOp lift(RustBuffer);
    static RustBuffer lower(const RescueOp &);
    static RescueOp read(RustStream &);
    static void write(RustStream &, const RescueOp &);
    static uint64_t allocation_size(const RescueOp &);
};
struct FfiConverterScopedKeyStage {
    static ScopedKeyStage lift(RustBuffer);
    static RustBuffer lower(const ScopedKeyStage &);
    static ScopedKeyStage read(RustStream &);
    static void write(RustStream &, const ScopedKeyStage &);
    static uint64_t allocation_size(const ScopedKeyStage &);
};

struct FfiConverterSdkError {
    static std::shared_ptr<SdkError> lift(RustBuffer buf);
    static RustBuffer lower(const SdkError &);
    static std::shared_ptr<SdkError> read(RustStream &stream);
    static void write(RustStream &stream, const SdkError &);
    static uint64_t allocation_size(const SdkError &);
};
struct FfiConverterSetting {
    static Setting lift(RustBuffer);
    static RustBuffer lower(const Setting &);
    static Setting read(RustStream &);
    static void write(RustStream &, const Setting &);
    static uint64_t allocation_size(const Setting &);
};
struct FfiConverterSlotKey {
    static SlotKey lift(RustBuffer);
    static RustBuffer lower(const SlotKey &);
    static SlotKey read(RustStream &);
    static void write(RustStream &, const SlotKey &);
    static uint64_t allocation_size(const SlotKey &);
};
struct FfiConverterSmartCall {
    static SmartCall lift(RustBuffer);
    static RustBuffer lower(const SmartCall &);
    static SmartCall read(RustStream &);
    static void write(RustStream &, const SmartCall &);
    static uint64_t allocation_size(const SmartCall &);
};
struct FfiConverterSource {
    static Source lift(RustBuffer);
    static RustBuffer lower(const Source &);
    static Source read(RustStream &);
    static void write(RustStream &, const Source &);
    static uint64_t allocation_size(const Source &);
};

struct FfiConverterStoreError {
    static std::shared_ptr<StoreError> lift(RustBuffer buf);
    static RustBuffer lower(const StoreError &);
    static std::shared_ptr<StoreError> read(RustStream &stream);
    static void write(RustStream &stream, const StoreError &);
    static uint64_t allocation_size(const StoreError &);
};
struct FfiConverterSubmitPath {
    static SubmitPath lift(RustBuffer);
    static RustBuffer lower(const SubmitPath &);
    static SubmitPath read(RustStream &);
    static void write(RustStream &, const SubmitPath &);
    static uint64_t allocation_size(const SubmitPath &);
};
struct FfiConverterTaxChoice {
    static TaxChoice lift(RustBuffer);
    static RustBuffer lower(const TaxChoice &);
    static TaxChoice read(RustStream &);
    static void write(RustStream &, const TaxChoice &);
    static uint64_t allocation_size(const TaxChoice &);
};
struct FfiConverterTaxDifference {
    static TaxDifference lift(RustBuffer);
    static RustBuffer lower(const TaxDifference &);
    static TaxDifference read(RustStream &);
    static void write(RustStream &, const TaxDifference &);
    static uint64_t allocation_size(const TaxDifference &);
};
struct FfiConverterTaxFitOffer {
    static TaxFitOffer lift(RustBuffer);
    static RustBuffer lower(const TaxFitOffer &);
    static TaxFitOffer read(RustStream &);
    static void write(RustStream &, const TaxFitOffer &);
    static uint64_t allocation_size(const TaxFitOffer &);
};
struct FfiConverterTaxKnown {
    static TaxKnown lift(RustBuffer);
    static RustBuffer lower(const TaxKnown &);
    static TaxKnown read(RustStream &);
    static void write(RustStream &, const TaxKnown &);
    static uint64_t allocation_size(const TaxKnown &);
};
struct FfiConverterTaxSentReference {
    static TaxSentReference lift(RustBuffer);
    static RustBuffer lower(const TaxSentReference &);
    static TaxSentReference read(RustStream &);
    static void write(RustStream &, const TaxSentReference &);
    static uint64_t allocation_size(const TaxSentReference &);
};
struct FfiConverterUnlock {
    static Unlock lift(RustBuffer);
    static RustBuffer lower(const Unlock &);
    static Unlock read(RustStream &);
    static void write(RustStream &, const Unlock &);
    static uint64_t allocation_size(const Unlock &);
};
struct FfiConverterWrapKind {
    static WrapKind lift(RustBuffer);
    static RustBuffer lower(const WrapKind &);
    static WrapKind read(RustStream &);
    static void write(RustStream &, const WrapKind &);
    static uint64_t allocation_size(const WrapKind &);
};
struct FfiConverterZetherAnonAmount {
    static ZetherAnonAmount lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonAmount &);
    static ZetherAnonAmount read(RustStream &);
    static void write(RustStream &, const ZetherAnonAmount &);
    static uint64_t allocation_size(const ZetherAnonAmount &);
};
struct FfiConverterZetherAnonAuditAmount {
    static ZetherAnonAuditAmount lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonAuditAmount &);
    static ZetherAnonAuditAmount read(RustStream &);
    static void write(RustStream &, const ZetherAnonAuditAmount &);
    static uint64_t allocation_size(const ZetherAnonAuditAmount &);
};
struct FfiConverterZetherAnonAuditLegAmount {
    static ZetherAnonAuditLegAmount lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonAuditLegAmount &);
    static ZetherAnonAuditLegAmount read(RustStream &);
    static void write(RustStream &, const ZetherAnonAuditLegAmount &);
    static uint64_t allocation_size(const ZetherAnonAuditLegAmount &);
};
struct FfiConverterZetherAnonAuditLink {
    static ZetherAnonAuditLink lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonAuditLink &);
    static ZetherAnonAuditLink read(RustStream &);
    static void write(RustStream &, const ZetherAnonAuditLink &);
    static uint64_t allocation_size(const ZetherAnonAuditLink &);
};
struct FfiConverterZetherAnonCustodian {
    static ZetherAnonCustodian lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonCustodian &);
    static ZetherAnonCustodian read(RustStream &);
    static void write(RustStream &, const ZetherAnonCustodian &);
    static uint64_t allocation_size(const ZetherAnonCustodian &);
};
struct FfiConverterZetherAnonCustodyRecord {
    static ZetherAnonCustodyRecord lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonCustodyRecord &);
    static ZetherAnonCustodyRecord read(RustStream &);
    static void write(RustStream &, const ZetherAnonCustodyRecord &);
    static uint64_t allocation_size(const ZetherAnonCustodyRecord &);
};
struct FfiConverterZetherAnonExit {
    static ZetherAnonExit lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonExit &);
    static ZetherAnonExit read(RustStream &);
    static void write(RustStream &, const ZetherAnonExit &);
    static uint64_t allocation_size(const ZetherAnonExit &);
};
struct FfiConverterZetherAnonLeg {
    static ZetherAnonLeg lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonLeg &);
    static ZetherAnonLeg read(RustStream &);
    static void write(RustStream &, const ZetherAnonLeg &);
    static uint64_t allocation_size(const ZetherAnonLeg &);
};
struct FfiConverterZetherAnonNoteChange {
    static ZetherAnonNoteChange lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonNoteChange &);
    static ZetherAnonNoteChange read(RustStream &);
    static void write(RustStream &, const ZetherAnonNoteChange &);
    static uint64_t allocation_size(const ZetherAnonNoteChange &);
};
struct FfiConverterZetherAnonNoteRef {
    static ZetherAnonNoteRef lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonNoteRef &);
    static ZetherAnonNoteRef read(RustStream &);
    static void write(RustStream &, const ZetherAnonNoteRef &);
    static uint64_t allocation_size(const ZetherAnonNoteRef &);
};
struct FfiConverterZetherAnonNoteState {
    static ZetherAnonNoteState lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonNoteState &);
    static ZetherAnonNoteState read(RustStream &);
    static void write(RustStream &, const ZetherAnonNoteState &);
    static uint64_t allocation_size(const ZetherAnonNoteState &);
};
struct FfiConverterZetherAnonTaxReference {
    static ZetherAnonTaxReference lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonTaxReference &);
    static ZetherAnonTaxReference read(RustStream &);
    static void write(RustStream &, const ZetherAnonTaxReference &);
    static uint64_t allocation_size(const ZetherAnonTaxReference &);
};
struct FfiConverterZetherAnonTier {
    static ZetherAnonTier lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonTier &);
    static ZetherAnonTier read(RustStream &);
    static void write(RustStream &, const ZetherAnonTier &);
    static uint64_t allocation_size(const ZetherAnonTier &);
};
struct FfiConverterZetherAnonVersionUse {
    static ZetherAnonVersionUse lift(RustBuffer);
    static RustBuffer lower(const ZetherAnonVersionUse &);
    static ZetherAnonVersionUse read(RustStream &);
    static void write(RustStream &, const ZetherAnonVersionUse &);
    static uint64_t allocation_size(const ZetherAnonVersionUse &);
};
struct FfiConverterZetherAuditEntry {
    static ZetherAuditEntry lift(RustBuffer);
    static RustBuffer lower(const ZetherAuditEntry &);
    static ZetherAuditEntry read(RustStream &);
    static void write(RustStream &, const ZetherAuditEntry &);
    static uint64_t allocation_size(const ZetherAuditEntry &);
};
struct FfiConverterZetherAuditLine {
    static ZetherAuditLine lift(RustBuffer);
    static RustBuffer lower(const ZetherAuditLine &);
    static ZetherAuditLine read(RustStream &);
    static void write(RustStream &, const ZetherAuditLine &);
    static uint64_t allocation_size(const ZetherAuditLine &);
};
struct FfiConverterZetherAuditPaid {
    static ZetherAuditPaid lift(RustBuffer);
    static RustBuffer lower(const ZetherAuditPaid &);
    static ZetherAuditPaid read(RustStream &);
    static void write(RustStream &, const ZetherAuditPaid &);
    static uint64_t allocation_size(const ZetherAuditPaid &);
};
struct FfiConverterZetherAuditorChoice {
    static ZetherAuditorChoice lift(RustBuffer);
    static RustBuffer lower(const ZetherAuditorChoice &);
    static ZetherAuditorChoice read(RustStream &);
    static void write(RustStream &, const ZetherAuditorChoice &);
    static uint64_t allocation_size(const ZetherAuditorChoice &);
};
struct FfiConverterZetherAuditorOf {
    static ZetherAuditorOf lift(RustBuffer);
    static RustBuffer lower(const ZetherAuditorOf &);
    static ZetherAuditorOf read(RustStream &);
    static void write(RustStream &, const ZetherAuditorOf &);
    static uint64_t allocation_size(const ZetherAuditorOf &);
};
struct FfiConverterZetherReceivedFrom {
    static ZetherReceivedFrom lift(RustBuffer);
    static RustBuffer lower(const ZetherReceivedFrom &);
    static ZetherReceivedFrom read(RustStream &);
    static void write(RustStream &, const ZetherReceivedFrom &);
    static uint64_t allocation_size(const ZetherReceivedFrom &);
};
struct FfiConverterZetherSecondAuditorForm {
    static ZetherSecondAuditorForm lift(RustBuffer);
    static RustBuffer lower(const ZetherSecondAuditorForm &);
    static ZetherSecondAuditorForm read(RustStream &);
    static void write(RustStream &, const ZetherSecondAuditorForm &);
    static uint64_t allocation_size(const ZetherSecondAuditorForm &);
};
struct FfiConverterZetherTaxPay {
    static ZetherTaxPay lift(RustBuffer);
    static RustBuffer lower(const ZetherTaxPay &);
    static ZetherTaxPay read(RustStream &);
    static void write(RustStream &, const ZetherTaxPay &);
    static uint64_t allocation_size(const ZetherTaxPay &);
};
struct FfiConverterZetherTaxReceiver {
    static ZetherTaxReceiver lift(RustBuffer);
    static RustBuffer lower(const ZetherTaxReceiver &);
    static ZetherTaxReceiver read(RustStream &);
    static void write(RustStream &, const ZetherTaxReceiver &);
    static uint64_t allocation_size(const ZetherTaxReceiver &);
};
struct FfiConverterZetherTaxSeal {
    static ZetherTaxSeal lift(RustBuffer);
    static RustBuffer lower(const ZetherTaxSeal &);
    static ZetherTaxSeal read(RustStream &);
    static void write(RustStream &, const ZetherTaxSeal &);
    static uint64_t allocation_size(const ZetherTaxSeal &);
};
struct FfiConverterOptionalUInt8 {
    static std::optional<uint8_t> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<uint8_t>& val);
    static std::optional<uint8_t> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<uint8_t>& value);
    static uint64_t allocation_size(const std::optional<uint8_t> &val);
};
struct FfiConverterOptionalUInt16 {
    static std::optional<uint16_t> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<uint16_t>& val);
    static std::optional<uint16_t> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<uint16_t>& value);
    static uint64_t allocation_size(const std::optional<uint16_t> &val);
};
struct FfiConverterOptionalUInt32 {
    static std::optional<uint32_t> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<uint32_t>& val);
    static std::optional<uint32_t> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<uint32_t>& value);
    static uint64_t allocation_size(const std::optional<uint32_t> &val);
};
struct FfiConverterOptionalUInt64 {
    static std::optional<uint64_t> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<uint64_t>& val);
    static std::optional<uint64_t> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<uint64_t>& value);
    static uint64_t allocation_size(const std::optional<uint64_t> &val);
};
struct FfiConverterOptionalBool {
    static std::optional<bool> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<bool>& val);
    static std::optional<bool> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<bool>& value);
    static uint64_t allocation_size(const std::optional<bool> &val);
};
struct FfiConverterOptionalString {
    static std::optional<std::string> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<std::string>& val);
    static std::optional<std::string> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<std::string>& value);
    static uint64_t allocation_size(const std::optional<std::string> &val);
};
struct FfiConverterOptionalBytes {
    static std::optional<std::vector<uint8_t>> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<std::vector<uint8_t>>& val);
    static std::optional<std::vector<uint8_t>> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<std::vector<uint8_t>>& value);
    static uint64_t allocation_size(const std::optional<std::vector<uint8_t>> &val);
};
struct FfiConverterOptionalAnonReceive {
    static std::shared_ptr<AnonReceive> lift(RustBuffer buf);
    static RustBuffer lower(const std::shared_ptr<AnonReceive>& val);
    static std::shared_ptr<AnonReceive> read(RustStream &stream);
    static void write(RustStream &stream, const std::shared_ptr<AnonReceive>& value);
    static uint64_t allocation_size(const std::shared_ptr<AnonReceive> &val);
};
struct FfiConverterOptionalCancelToken {
    static std::shared_ptr<CancelToken> lift(RustBuffer buf);
    static RustBuffer lower(const std::shared_ptr<CancelToken>& val);
    static std::shared_ptr<CancelToken> read(RustStream &stream);
    static void write(RustStream &stream, const std::shared_ptr<CancelToken>& value);
    static uint64_t allocation_size(const std::shared_ptr<CancelToken> &val);
};
struct FfiConverterOptionalPqzAnonViewKey {
    static std::shared_ptr<PqzAnonViewKey> lift(RustBuffer buf);
    static RustBuffer lower(const std::shared_ptr<PqzAnonViewKey>& val);
    static std::shared_ptr<PqzAnonViewKey> read(RustStream &stream);
    static void write(RustStream &stream, const std::shared_ptr<PqzAnonViewKey>& value);
    static uint64_t allocation_size(const std::shared_ptr<PqzAnonViewKey> &val);
};
struct FfiConverterOptionalProfileKeychain {
    static std::shared_ptr<ProfileKeychain> lift(RustBuffer buf);
    static RustBuffer lower(const std::shared_ptr<ProfileKeychain>& val);
    static std::shared_ptr<ProfileKeychain> read(RustStream &stream);
    static void write(RustStream &stream, const std::shared_ptr<ProfileKeychain>& value);
    static uint64_t allocation_size(const std::shared_ptr<ProfileKeychain> &val);
};
struct FfiConverterOptionalRegistryWrite {
    static std::shared_ptr<RegistryWrite> lift(RustBuffer buf);
    static RustBuffer lower(const std::shared_ptr<RegistryWrite>& val);
    static std::shared_ptr<RegistryWrite> read(RustStream &stream);
    static void write(RustStream &stream, const std::shared_ptr<RegistryWrite>& value);
    static uint64_t allocation_size(const std::shared_ptr<RegistryWrite> &val);
};
struct FfiConverterOptionalSecretBytes {
    static std::shared_ptr<SecretBytes> lift(RustBuffer buf);
    static RustBuffer lower(const std::shared_ptr<SecretBytes>& val);
    static std::shared_ptr<SecretBytes> read(RustStream &stream);
    static void write(RustStream &stream, const std::shared_ptr<SecretBytes>& value);
    static uint64_t allocation_size(const std::shared_ptr<SecretBytes> &val);
};
struct FfiConverterOptionalSyncAuthenticator {
    static std::shared_ptr<SyncAuthenticator> lift(RustBuffer buf);
    static RustBuffer lower(const std::shared_ptr<SyncAuthenticator>& val);
    static std::shared_ptr<SyncAuthenticator> read(RustStream &stream);
    static void write(RustStream &stream, const std::shared_ptr<SyncAuthenticator>& value);
    static uint64_t allocation_size(const std::shared_ptr<SyncAuthenticator> &val);
};
struct FfiConverterOptionalZetherAnonViewKey {
    static std::shared_ptr<ZetherAnonViewKey> lift(RustBuffer buf);
    static RustBuffer lower(const std::shared_ptr<ZetherAnonViewKey>& val);
    static std::shared_ptr<ZetherAnonViewKey> read(RustStream &stream);
    static void write(RustStream &stream, const std::shared_ptr<ZetherAnonViewKey>& value);
    static uint64_t allocation_size(const std::shared_ptr<ZetherAnonViewKey> &val);
};
struct FfiConverterOptionalTypeAcceptPqzTokenKeyExposure {
    static std::optional<AcceptPqzTokenKeyExposure> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<AcceptPqzTokenKeyExposure>& val);
    static std::optional<AcceptPqzTokenKeyExposure> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<AcceptPqzTokenKeyExposure>& value);
    static uint64_t allocation_size(const std::optional<AcceptPqzTokenKeyExposure> &val);
};
struct FfiConverterOptionalTypeAnonPayeeTerms {
    static std::optional<AnonPayeeTerms> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<AnonPayeeTerms>& val);
    static std::optional<AnonPayeeTerms> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<AnonPayeeTerms>& value);
    static uint64_t allocation_size(const std::optional<AnonPayeeTerms> &val);
};
struct FfiConverterOptionalTypeAnonReceived {
    static std::optional<AnonReceived> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<AnonReceived>& val);
    static std::optional<AnonReceived> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<AnonReceived>& value);
    static uint64_t allocation_size(const std::optional<AnonReceived> &val);
};
struct FfiConverterOptionalTypeConfirmImportedResign {
    static std::optional<ConfirmImportedResign> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<ConfirmImportedResign>& val);
    static std::optional<ConfirmImportedResign> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<ConfirmImportedResign>& value);
    static uint64_t allocation_size(const std::optional<ConfirmImportedResign> &val);
};
struct FfiConverterOptionalTypeConfirmMigratedSeeds {
    static std::optional<ConfirmMigratedSeeds> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<ConfirmMigratedSeeds>& val);
    static std::optional<ConfirmMigratedSeeds> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<ConfirmMigratedSeeds>& value);
    static uint64_t allocation_size(const std::optional<ConfirmMigratedSeeds> &val);
};
struct FfiConverterOptionalTypeConfirmPayerLink {
    static std::optional<ConfirmPayerLink> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<ConfirmPayerLink>& val);
    static std::optional<ConfirmPayerLink> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<ConfirmPayerLink>& value);
    static uint64_t allocation_size(const std::optional<ConfirmPayerLink> &val);
};
struct FfiConverterOptionalTypeConfirmRemoveUnbacked {
    static std::optional<ConfirmRemoveUnbacked> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<ConfirmRemoveUnbacked>& val);
    static std::optional<ConfirmRemoveUnbacked> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<ConfirmRemoveUnbacked>& value);
    static uint64_t allocation_size(const std::optional<ConfirmRemoveUnbacked> &val);
};
struct FfiConverterOptionalTypeCursor {
    static std::optional<Cursor> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<Cursor>& val);
    static std::optional<Cursor> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<Cursor>& value);
    static uint64_t allocation_size(const std::optional<Cursor> &val);
};
struct FfiConverterOptionalTypeGasPerByte {
    static std::optional<GasPerByte> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<GasPerByte>& val);
    static std::optional<GasPerByte> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<GasPerByte>& value);
    static uint64_t allocation_size(const std::optional<GasPerByte> &val);
};
struct FfiConverterOptionalTypeGasPerItem {
    static std::optional<GasPerItem> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<GasPerItem>& val);
    static std::optional<GasPerItem> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<GasPerItem>& value);
    static uint64_t allocation_size(const std::optional<GasPerItem> &val);
};
struct FfiConverterOptionalTypeGasSources {
    static std::optional<GasSources> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<GasSources>& val);
    static std::optional<GasSources> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<GasSources>& value);
    static uint64_t allocation_size(const std::optional<GasSources> &val);
};
struct FfiConverterOptionalTypeInvoiceReference {
    static std::optional<InvoiceReference> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<InvoiceReference>& val);
    static std::optional<InvoiceReference> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<InvoiceReference>& value);
    static uint64_t allocation_size(const std::optional<InvoiceReference> &val);
};
struct FfiConverterOptionalTypeInvoiceSigned {
    static std::optional<InvoiceSigned> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<InvoiceSigned>& val);
    static std::optional<InvoiceSigned> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<InvoiceSigned>& value);
    static uint64_t allocation_size(const std::optional<InvoiceSigned> &val);
};
struct FfiConverterOptionalTypeKdfParams {
    static std::optional<KdfParams> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<KdfParams>& val);
    static std::optional<KdfParams> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<KdfParams>& value);
    static uint64_t allocation_size(const std::optional<KdfParams> &val);
};
struct FfiConverterOptionalTypeKemRecord {
    static std::optional<KemRecord> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<KemRecord>& val);
    static std::optional<KemRecord> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<KemRecord>& value);
    static uint64_t allocation_size(const std::optional<KemRecord> &val);
};
struct FfiConverterOptionalTypeKeyPolicy {
    static std::optional<KeyPolicy> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<KeyPolicy>& val);
    static std::optional<KeyPolicy> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<KeyPolicy>& value);
    static uint64_t allocation_size(const std::optional<KeyPolicy> &val);
};
struct FfiConverterOptionalTypeLimits {
    static std::optional<Limits> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<Limits>& val);
    static std::optional<Limits> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<Limits>& value);
    static uint64_t allocation_size(const std::optional<Limits> &val);
};
struct FfiConverterOptionalTypeMigratedSeeds {
    static std::optional<MigratedSeeds> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<MigratedSeeds>& val);
    static std::optional<MigratedSeeds> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<MigratedSeeds>& value);
    static uint64_t allocation_size(const std::optional<MigratedSeeds> &val);
};
struct FfiConverterOptionalTypeOrderRecord {
    static std::optional<OrderRecord> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<OrderRecord>& val);
    static std::optional<OrderRecord> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<OrderRecord>& value);
    static uint64_t allocation_size(const std::optional<OrderRecord> &val);
};
struct FfiConverterOptionalTypePqzAnonAspLists {
    static std::optional<PqzAnonAspLists> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<PqzAnonAspLists>& val);
    static std::optional<PqzAnonAspLists> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<PqzAnonAspLists>& value);
    static uint64_t allocation_size(const std::optional<PqzAnonAspLists> &val);
};
struct FfiConverterOptionalTypePqzAnonCustodyAttestation {
    static std::optional<PqzAnonCustodyAttestation> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<PqzAnonCustodyAttestation>& val);
    static std::optional<PqzAnonCustodyAttestation> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<PqzAnonCustodyAttestation>& value);
    static uint64_t allocation_size(const std::optional<PqzAnonCustodyAttestation> &val);
};
struct FfiConverterOptionalTypePqzAnonGroupDepositHidden {
    static std::optional<PqzAnonGroupDepositHidden> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<PqzAnonGroupDepositHidden>& val);
    static std::optional<PqzAnonGroupDepositHidden> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<PqzAnonGroupDepositHidden>& value);
    static uint64_t allocation_size(const std::optional<PqzAnonGroupDepositHidden> &val);
};
struct FfiConverterOptionalTypePqzAnonGroupDepositPublic {
    static std::optional<PqzAnonGroupDepositPublic> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<PqzAnonGroupDepositPublic>& val);
    static std::optional<PqzAnonGroupDepositPublic> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<PqzAnonGroupDepositPublic>& value);
    static uint64_t allocation_size(const std::optional<PqzAnonGroupDepositPublic> &val);
};
struct FfiConverterOptionalTypePqzAnonTaxPaid {
    static std::optional<PqzAnonTaxPaid> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<PqzAnonTaxPaid>& val);
    static std::optional<PqzAnonTaxPaid> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<PqzAnonTaxPaid>& value);
    static uint64_t allocation_size(const std::optional<PqzAnonTaxPaid> &val);
};
struct FfiConverterOptionalTypePqzAnonTaxTerms {
    static std::optional<PqzAnonTaxTerms> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<PqzAnonTaxTerms>& val);
    static std::optional<PqzAnonTaxTerms> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<PqzAnonTaxTerms>& value);
    static uint64_t allocation_size(const std::optional<PqzAnonTaxTerms> &val);
};
struct FfiConverterOptionalTypePqzAuditTax {
    static std::optional<PqzAuditTax> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<PqzAuditTax>& val);
    static std::optional<PqzAuditTax> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<PqzAuditTax>& value);
    static uint64_t allocation_size(const std::optional<PqzAuditTax> &val);
};
struct FfiConverterOptionalTypePqzHiddenFee {
    static std::optional<PqzHiddenFee> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<PqzHiddenFee>& val);
    static std::optional<PqzHiddenFee> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<PqzHiddenFee>& value);
    static uint64_t allocation_size(const std::optional<PqzHiddenFee> &val);
};
struct FfiConverterOptionalTypePqzReceivedTax {
    static std::optional<PqzReceivedTax> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<PqzReceivedTax>& val);
    static std::optional<PqzReceivedTax> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<PqzReceivedTax>& value);
    static uint64_t allocation_size(const std::optional<PqzReceivedTax> &val);
};
struct FfiConverterOptionalTypePqzSecondAuditor {
    static std::optional<PqzSecondAuditor> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<PqzSecondAuditor>& val);
    static std::optional<PqzSecondAuditor> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<PqzSecondAuditor>& value);
    static uint64_t allocation_size(const std::optional<PqzSecondAuditor> &val);
};
struct FfiConverterOptionalTypePqzSecondAuditorOf {
    static std::optional<PqzSecondAuditorOf> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<PqzSecondAuditorOf>& val);
    static std::optional<PqzSecondAuditorOf> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<PqzSecondAuditorOf>& value);
    static uint64_t allocation_size(const std::optional<PqzSecondAuditorOf> &val);
};
struct FfiConverterOptionalTypePqzSecondAuditorPayer {
    static std::optional<PqzSecondAuditorPayer> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<PqzSecondAuditorPayer>& val);
    static std::optional<PqzSecondAuditorPayer> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<PqzSecondAuditorPayer>& value);
    static uint64_t allocation_size(const std::optional<PqzSecondAuditorPayer> &val);
};
struct FfiConverterOptionalTypePqzSecondReview {
    static std::optional<PqzSecondReview> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<PqzSecondReview>& val);
    static std::optional<PqzSecondReview> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<PqzSecondReview>& value);
    static uint64_t allocation_size(const std::optional<PqzSecondReview> &val);
};
struct FfiConverterOptionalTypePqzTaxSentAmounts {
    static std::optional<PqzTaxSentAmounts> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<PqzTaxSentAmounts>& val);
    static std::optional<PqzTaxSentAmounts> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<PqzTaxSentAmounts>& value);
    static uint64_t allocation_size(const std::optional<PqzTaxSentAmounts> &val);
};
struct FfiConverterOptionalTypeRegistrationGas {
    static std::optional<RegistrationGas> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<RegistrationGas>& val);
    static std::optional<RegistrationGas> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<RegistrationGas>& value);
    static uint64_t allocation_size(const std::optional<RegistrationGas> &val);
};
struct FfiConverterOptionalTypeRegistryJob {
    static std::optional<RegistryJob> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<RegistryJob>& val);
    static std::optional<RegistryJob> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<RegistryJob>& value);
    static uint64_t allocation_size(const std::optional<RegistryJob> &val);
};
struct FfiConverterOptionalTypeStoredItem {
    static std::optional<StoredItem> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<StoredItem>& val);
    static std::optional<StoredItem> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<StoredItem>& value);
    static uint64_t allocation_size(const std::optional<StoredItem> &val);
};
struct FfiConverterOptionalTypeSubmitQuote {
    static std::optional<SubmitQuote> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<SubmitQuote>& val);
    static std::optional<SubmitQuote> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<SubmitQuote>& value);
    static uint64_t allocation_size(const std::optional<SubmitQuote> &val);
};
struct FfiConverterOptionalTypeTaxFit {
    static std::optional<TaxFit> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<TaxFit>& val);
    static std::optional<TaxFit> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<TaxFit>& value);
    static uint64_t allocation_size(const std::optional<TaxFit> &val);
};
struct FfiConverterOptionalTypeTaxOpened {
    static std::optional<TaxOpened> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<TaxOpened>& val);
    static std::optional<TaxOpened> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<TaxOpened>& value);
    static uint64_t allocation_size(const std::optional<TaxOpened> &val);
};
struct FfiConverterOptionalTypeWebAuthnArgs {
    static std::optional<WebAuthnArgs> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<WebAuthnArgs>& val);
    static std::optional<WebAuthnArgs> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<WebAuthnArgs>& value);
    static uint64_t allocation_size(const std::optional<WebAuthnArgs> &val);
};
struct FfiConverterOptionalTypeZetherAnonAspLists {
    static std::optional<ZetherAnonAspLists> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<ZetherAnonAspLists>& val);
    static std::optional<ZetherAnonAspLists> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<ZetherAnonAspLists>& value);
    static uint64_t allocation_size(const std::optional<ZetherAnonAspLists> &val);
};
struct FfiConverterOptionalTypeZetherAnonCustodyAttestation {
    static std::optional<ZetherAnonCustodyAttestation> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<ZetherAnonCustodyAttestation>& val);
    static std::optional<ZetherAnonCustodyAttestation> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<ZetherAnonCustodyAttestation>& value);
    static uint64_t allocation_size(const std::optional<ZetherAnonCustodyAttestation> &val);
};
struct FfiConverterOptionalTypeZetherAnonGroupDeposit {
    static std::optional<ZetherAnonGroupDeposit> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<ZetherAnonGroupDeposit>& val);
    static std::optional<ZetherAnonGroupDeposit> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<ZetherAnonGroupDeposit>& value);
    static uint64_t allocation_size(const std::optional<ZetherAnonGroupDeposit> &val);
};
struct FfiConverterOptionalTypeZetherAnonRelayer {
    static std::optional<ZetherAnonRelayer> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<ZetherAnonRelayer>& val);
    static std::optional<ZetherAnonRelayer> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<ZetherAnonRelayer>& value);
    static uint64_t allocation_size(const std::optional<ZetherAnonRelayer> &val);
};
struct FfiConverterOptionalTypeZetherAnonTaxDetail {
    static std::optional<ZetherAnonTaxDetail> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<ZetherAnonTaxDetail>& val);
    static std::optional<ZetherAnonTaxDetail> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<ZetherAnonTaxDetail>& value);
    static uint64_t allocation_size(const std::optional<ZetherAnonTaxDetail> &val);
};
struct FfiConverterOptionalTypeZetherAuditTax {
    static std::optional<ZetherAuditTax> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<ZetherAuditTax>& val);
    static std::optional<ZetherAuditTax> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<ZetherAuditTax>& value);
    static uint64_t allocation_size(const std::optional<ZetherAuditTax> &val);
};
struct FfiConverterOptionalTypeZetherHiddenFee {
    static std::optional<ZetherHiddenFee> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<ZetherHiddenFee>& val);
    static std::optional<ZetherHiddenFee> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<ZetherHiddenFee>& value);
    static uint64_t allocation_size(const std::optional<ZetherHiddenFee> &val);
};
struct FfiConverterOptionalTypeZetherPoolRelease {
    static std::optional<ZetherPoolRelease> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<ZetherPoolRelease>& val);
    static std::optional<ZetherPoolRelease> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<ZetherPoolRelease>& value);
    static uint64_t allocation_size(const std::optional<ZetherPoolRelease> &val);
};
struct FfiConverterOptionalTypeZetherSecondAuditor {
    static std::optional<ZetherSecondAuditor> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<ZetherSecondAuditor>& val);
    static std::optional<ZetherSecondAuditor> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<ZetherSecondAuditor>& value);
    static uint64_t allocation_size(const std::optional<ZetherSecondAuditor> &val);
};
struct FfiConverterOptionalTypeZetherSecondAuditorOf {
    static std::optional<ZetherSecondAuditorOf> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<ZetherSecondAuditorOf>& val);
    static std::optional<ZetherSecondAuditorOf> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<ZetherSecondAuditorOf>& value);
    static uint64_t allocation_size(const std::optional<ZetherSecondAuditorOf> &val);
};
struct FfiConverterOptionalTypeZetherSecondAuditorPayer {
    static std::optional<ZetherSecondAuditorPayer> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<ZetherSecondAuditorPayer>& val);
    static std::optional<ZetherSecondAuditorPayer> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<ZetherSecondAuditorPayer>& value);
    static uint64_t allocation_size(const std::optional<ZetherSecondAuditorPayer> &val);
};
struct FfiConverterOptionalAdminAct {
    static std::optional<AdminAct> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<AdminAct>& val);
    static std::optional<AdminAct> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<AdminAct>& value);
    static uint64_t allocation_size(const std::optional<AdminAct> &val);
};
struct FfiConverterOptionalAnonPayee {
    static std::optional<AnonPayee> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<AnonPayee>& val);
    static std::optional<AnonPayee> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<AnonPayee>& value);
    static uint64_t allocation_size(const std::optional<AnonPayee> &val);
};
struct FfiConverterOptionalEndpointAuth {
    static std::optional<EndpointAuth> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<EndpointAuth>& val);
    static std::optional<EndpointAuth> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<EndpointAuth>& value);
    static uint64_t allocation_size(const std::optional<EndpointAuth> &val);
};
struct FfiConverterOptionalEvent {
    static std::optional<Event> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<Event>& val);
    static std::optional<Event> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<Event>& value);
    static uint64_t allocation_size(const std::optional<Event> &val);
};
struct FfiConverterOptionalFamilyParams {
    static std::optional<FamilyParams> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<FamilyParams>& val);
    static std::optional<FamilyParams> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<FamilyParams>& value);
    static uint64_t allocation_size(const std::optional<FamilyParams> &val);
};
struct FfiConverterOptionalHolderKind {
    static std::optional<HolderKind> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<HolderKind>& val);
    static std::optional<HolderKind> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<HolderKind>& value);
    static uint64_t allocation_size(const std::optional<HolderKind> &val);
};
struct FfiConverterOptionalKeyRef {
    static std::optional<KeyRef> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<KeyRef>& val);
    static std::optional<KeyRef> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<KeyRef>& value);
    static uint64_t allocation_size(const std::optional<KeyRef> &val);
};
struct FfiConverterOptionalL1Fee {
    static std::optional<L1Fee> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<L1Fee>& val);
    static std::optional<L1Fee> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<L1Fee>& value);
    static uint64_t allocation_size(const std::optional<L1Fee> &val);
};
struct FfiConverterOptionalPqzAnonApart {
    static std::optional<PqzAnonApart> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<PqzAnonApart>& val);
    static std::optional<PqzAnonApart> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<PqzAnonApart>& value);
    static uint64_t allocation_size(const std::optional<PqzAnonApart> &val);
};
struct FfiConverterOptionalPqzAnonCarrier {
    static std::optional<PqzAnonCarrier> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<PqzAnonCarrier>& val);
    static std::optional<PqzAnonCarrier> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<PqzAnonCarrier>& value);
    static uint64_t allocation_size(const std::optional<PqzAnonCarrier> &val);
};
struct FfiConverterOptionalPqzAnonExit {
    static std::optional<PqzAnonExit> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<PqzAnonExit>& val);
    static std::optional<PqzAnonExit> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<PqzAnonExit>& value);
    static uint64_t allocation_size(const std::optional<PqzAnonExit> &val);
};
struct FfiConverterOptionalPqzAnonOwedBy {
    static std::optional<PqzAnonOwedBy> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<PqzAnonOwedBy>& val);
    static std::optional<PqzAnonOwedBy> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<PqzAnonOwedBy>& value);
    static uint64_t allocation_size(const std::optional<PqzAnonOwedBy> &val);
};
struct FfiConverterOptionalPqzAnonOwes {
    static std::optional<PqzAnonOwes> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<PqzAnonOwes>& val);
    static std::optional<PqzAnonOwes> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<PqzAnonOwes>& value);
    static uint64_t allocation_size(const std::optional<PqzAnonOwes> &val);
};
struct FfiConverterOptionalPqzAnonOwnSteps {
    static std::optional<PqzAnonOwnSteps> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<PqzAnonOwnSteps>& val);
    static std::optional<PqzAnonOwnSteps> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<PqzAnonOwnSteps>& value);
    static uint64_t allocation_size(const std::optional<PqzAnonOwnSteps> &val);
};
struct FfiConverterOptionalPqzUnread {
    static std::optional<PqzUnread> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<PqzUnread>& val);
    static std::optional<PqzUnread> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<PqzUnread>& value);
    static uint64_t allocation_size(const std::optional<PqzUnread> &val);
};
struct FfiConverterOptionalProfileUnlock {
    static std::optional<ProfileUnlock> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<ProfileUnlock>& val);
    static std::optional<ProfileUnlock> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<ProfileUnlock>& value);
    static uint64_t allocation_size(const std::optional<ProfileUnlock> &val);
};
struct FfiConverterOptionalSubmitPath {
    static std::optional<SubmitPath> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<SubmitPath>& val);
    static std::optional<SubmitPath> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<SubmitPath>& value);
    static uint64_t allocation_size(const std::optional<SubmitPath> &val);
};
struct FfiConverterOptionalTaxChoice {
    static std::optional<TaxChoice> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<TaxChoice>& val);
    static std::optional<TaxChoice> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<TaxChoice>& value);
    static uint64_t allocation_size(const std::optional<TaxChoice> &val);
};
struct FfiConverterOptionalZetherAnonExit {
    static std::optional<ZetherAnonExit> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<ZetherAnonExit>& val);
    static std::optional<ZetherAnonExit> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<ZetherAnonExit>& value);
    static uint64_t allocation_size(const std::optional<ZetherAnonExit> &val);
};
struct FfiConverterOptionalZetherAuditorChoice {
    static std::optional<ZetherAuditorChoice> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<ZetherAuditorChoice>& val);
    static std::optional<ZetherAuditorChoice> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<ZetherAuditorChoice>& value);
    static uint64_t allocation_size(const std::optional<ZetherAuditorChoice> &val);
};
struct FfiConverterOptionalZetherAuditorOf {
    static std::optional<ZetherAuditorOf> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<ZetherAuditorOf>& val);
    static std::optional<ZetherAuditorOf> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<ZetherAuditorOf>& value);
    static uint64_t allocation_size(const std::optional<ZetherAuditorOf> &val);
};
struct FfiConverterOptionalSequenceUInt64 {
    static std::optional<std::vector<uint64_t>> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<std::vector<uint64_t>>& val);
    static std::optional<std::vector<uint64_t>> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<std::vector<uint64_t>>& value);
    static uint64_t allocation_size(const std::optional<std::vector<uint64_t>> &val);
};
struct FfiConverterOptionalSequenceTypeAnonDedication {
    static std::optional<std::vector<AnonDedication>> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<std::vector<AnonDedication>>& val);
    static std::optional<std::vector<AnonDedication>> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<std::vector<AnonDedication>>& value);
    static uint64_t allocation_size(const std::optional<std::vector<AnonDedication>> &val);
};
struct FfiConverterOptionalTypeAllowOpaqueCall {
    static std::optional<AllowOpaqueCall> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<AllowOpaqueCall>& val);
    static std::optional<AllowOpaqueCall> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<AllowOpaqueCall>& value);
    static uint64_t allocation_size(const std::optional<AllowOpaqueCall> &val);
};
struct FfiConverterOptionalTypeConfirmDeleteUnbacked {
    static std::optional<ConfirmDeleteUnbacked> lift(RustBuffer buf);
    static RustBuffer lower(const std::optional<ConfirmDeleteUnbacked>& val);
    static std::optional<ConfirmDeleteUnbacked> read(RustStream &stream);
    static void write(RustStream &stream, const std::optional<ConfirmDeleteUnbacked>& value);
    static uint64_t allocation_size(const std::optional<ConfirmDeleteUnbacked> &val);
};

struct FfiConverterSequenceUInt16 {
    static std::vector<uint16_t> lift(RustBuffer);
    static RustBuffer lower(const std::vector<uint16_t> &);
    static std::vector<uint16_t> read(RustStream &);
    static void write(RustStream &, const std::vector<uint16_t> &);
    static uint64_t allocation_size(const std::vector<uint16_t> &);
};

struct FfiConverterSequenceUInt32 {
    static std::vector<uint32_t> lift(RustBuffer);
    static RustBuffer lower(const std::vector<uint32_t> &);
    static std::vector<uint32_t> read(RustStream &);
    static void write(RustStream &, const std::vector<uint32_t> &);
    static uint64_t allocation_size(const std::vector<uint32_t> &);
};

struct FfiConverterSequenceUInt64 {
    static std::vector<uint64_t> lift(RustBuffer);
    static RustBuffer lower(const std::vector<uint64_t> &);
    static std::vector<uint64_t> read(RustStream &);
    static void write(RustStream &, const std::vector<uint64_t> &);
    static uint64_t allocation_size(const std::vector<uint64_t> &);
};

struct FfiConverterSequenceString {
    static std::vector<std::string> lift(RustBuffer);
    static RustBuffer lower(const std::vector<std::string> &);
    static std::vector<std::string> read(RustStream &);
    static void write(RustStream &, const std::vector<std::string> &);
    static uint64_t allocation_size(const std::vector<std::string> &);
};

struct FfiConverterSequenceBytes {
    static std::vector<std::vector<uint8_t>> lift(RustBuffer);
    static RustBuffer lower(const std::vector<std::vector<uint8_t>> &);
    static std::vector<std::vector<uint8_t>> read(RustStream &);
    static void write(RustStream &, const std::vector<std::vector<uint8_t>> &);
    static uint64_t allocation_size(const std::vector<std::vector<uint8_t>> &);
};

struct FfiConverterSequenceRegistryWrite {
    static std::vector<std::shared_ptr<RegistryWrite>> lift(RustBuffer);
    static RustBuffer lower(const std::vector<std::shared_ptr<RegistryWrite>> &);
    static std::vector<std::shared_ptr<RegistryWrite>> read(RustStream &);
    static void write(RustStream &, const std::vector<std::shared_ptr<RegistryWrite>> &);
    static uint64_t allocation_size(const std::vector<std::shared_ptr<RegistryWrite>> &);
};

struct FfiConverterSequenceTypeAccountInfo {
    static std::vector<AccountInfo> lift(RustBuffer);
    static RustBuffer lower(const std::vector<AccountInfo> &);
    static std::vector<AccountInfo> read(RustStream &);
    static void write(RustStream &, const std::vector<AccountInfo> &);
    static uint64_t allocation_size(const std::vector<AccountInfo> &);
};

struct FfiConverterSequenceTypeAnonDedication {
    static std::vector<AnonDedication> lift(RustBuffer);
    static RustBuffer lower(const std::vector<AnonDedication> &);
    static std::vector<AnonDedication> read(RustStream &);
    static void write(RustStream &, const std::vector<AnonDedication> &);
    static uint64_t allocation_size(const std::vector<AnonDedication> &);
};

struct FfiConverterSequenceTypeAnonOwed {
    static std::vector<AnonOwed> lift(RustBuffer);
    static RustBuffer lower(const std::vector<AnonOwed> &);
    static std::vector<AnonOwed> read(RustStream &);
    static void write(RustStream &, const std::vector<AnonOwed> &);
    static uint64_t allocation_size(const std::vector<AnonOwed> &);
};

struct FfiConverterSequenceTypeBlsMultiPart {
    static std::vector<BlsMultiPart> lift(RustBuffer);
    static RustBuffer lower(const std::vector<BlsMultiPart> &);
    static std::vector<BlsMultiPart> read(RustStream &);
    static void write(RustStream &, const std::vector<BlsMultiPart> &);
    static uint64_t allocation_size(const std::vector<BlsMultiPart> &);
};

struct FfiConverterSequenceTypeChainProfile {
    static std::vector<ChainProfile> lift(RustBuffer);
    static RustBuffer lower(const std::vector<ChainProfile> &);
    static std::vector<ChainProfile> read(RustStream &);
    static void write(RustStream &, const std::vector<ChainProfile> &);
    static uint64_t allocation_size(const std::vector<ChainProfile> &);
};

struct FfiConverterSequenceTypeCredentialRef {
    static std::vector<CredentialRef> lift(RustBuffer);
    static RustBuffer lower(const std::vector<CredentialRef> &);
    static std::vector<CredentialRef> read(RustStream &);
    static void write(RustStream &, const std::vector<CredentialRef> &);
    static uint64_t allocation_size(const std::vector<CredentialRef> &);
};

struct FfiConverterSequenceTypeEndpoint {
    static std::vector<Endpoint> lift(RustBuffer);
    static RustBuffer lower(const std::vector<Endpoint> &);
    static std::vector<Endpoint> read(RustStream &);
    static void write(RustStream &, const std::vector<Endpoint> &);
    static uint64_t allocation_size(const std::vector<Endpoint> &);
};

struct FfiConverterSequenceTypeEndpointConfig {
    static std::vector<EndpointConfig> lift(RustBuffer);
    static RustBuffer lower(const std::vector<EndpointConfig> &);
    static std::vector<EndpointConfig> read(RustStream &);
    static void write(RustStream &, const std::vector<EndpointConfig> &);
    static uint64_t allocation_size(const std::vector<EndpointConfig> &);
};

struct FfiConverterSequenceTypeGasBase {
    static std::vector<GasBase> lift(RustBuffer);
    static RustBuffer lower(const std::vector<GasBase> &);
    static std::vector<GasBase> read(RustStream &);
    static void write(RustStream &, const std::vector<GasBase> &);
    static uint64_t allocation_size(const std::vector<GasBase> &);
};

struct FfiConverterSequenceTypeGasTable {
    static std::vector<GasTable> lift(RustBuffer);
    static RustBuffer lower(const std::vector<GasTable> &);
    static std::vector<GasTable> read(RustStream &);
    static void write(RustStream &, const std::vector<GasTable> &);
    static uint64_t allocation_size(const std::vector<GasTable> &);
};

struct FfiConverterSequenceTypeGasVerify {
    static std::vector<GasVerify> lift(RustBuffer);
    static RustBuffer lower(const std::vector<GasVerify> &);
    static std::vector<GasVerify> read(RustStream &);
    static void write(RustStream &, const std::vector<GasVerify> &);
    static uint64_t allocation_size(const std::vector<GasVerify> &);
};

struct FfiConverterSequenceTypeHiddenMatch {
    static std::vector<HiddenMatch> lift(RustBuffer);
    static RustBuffer lower(const std::vector<HiddenMatch> &);
    static std::vector<HiddenMatch> read(RustStream &);
    static void write(RustStream &, const std::vector<HiddenMatch> &);
    static uint64_t allocation_size(const std::vector<HiddenMatch> &);
};

struct FfiConverterSequenceTypeHistoryItem {
    static std::vector<HistoryItem> lift(RustBuffer);
    static RustBuffer lower(const std::vector<HistoryItem> &);
    static std::vector<HistoryItem> read(RustStream &);
    static void write(RustStream &, const std::vector<HistoryItem> &);
    static uint64_t allocation_size(const std::vector<HistoryItem> &);
};

struct FfiConverterSequenceTypeLiquidityToken {
    static std::vector<LiquidityToken> lift(RustBuffer);
    static RustBuffer lower(const std::vector<LiquidityToken> &);
    static std::vector<LiquidityToken> read(RustStream &);
    static void write(RustStream &, const std::vector<LiquidityToken> &);
    static uint64_t allocation_size(const std::vector<LiquidityToken> &);
};

struct FfiConverterSequenceTypeListedDex {
    static std::vector<ListedDex> lift(RustBuffer);
    static RustBuffer lower(const std::vector<ListedDex> &);
    static std::vector<ListedDex> read(RustStream &);
    static void write(RustStream &, const std::vector<ListedDex> &);
    static uint64_t allocation_size(const std::vector<ListedDex> &);
};

struct FfiConverterSequenceTypeListedToken {
    static std::vector<ListedToken> lift(RustBuffer);
    static RustBuffer lower(const std::vector<ListedToken> &);
    static std::vector<ListedToken> read(RustStream &);
    static void write(RustStream &, const std::vector<ListedToken> &);
    static uint64_t allocation_size(const std::vector<ListedToken> &);
};

struct FfiConverterSequenceTypeMsigLeafValue {
    static std::vector<MsigLeafValue> lift(RustBuffer);
    static RustBuffer lower(const std::vector<MsigLeafValue> &);
    static std::vector<MsigLeafValue> read(RustStream &);
    static void write(RustStream &, const std::vector<MsigLeafValue> &);
    static uint64_t allocation_size(const std::vector<MsigLeafValue> &);
};

struct FfiConverterSequenceTypeMsigMemberArgs {
    static std::vector<MsigMemberArgs> lift(RustBuffer);
    static RustBuffer lower(const std::vector<MsigMemberArgs> &);
    static std::vector<MsigMemberArgs> read(RustStream &);
    static void write(RustStream &, const std::vector<MsigMemberArgs> &);
    static uint64_t allocation_size(const std::vector<MsigMemberArgs> &);
};

struct FfiConverterSequenceTypeMsigSlotState {
    static std::vector<MsigSlotState> lift(RustBuffer);
    static RustBuffer lower(const std::vector<MsigSlotState> &);
    static std::vector<MsigSlotState> read(RustStream &);
    static void write(RustStream &, const std::vector<MsigSlotState> &);
    static uint64_t allocation_size(const std::vector<MsigSlotState> &);
};

struct FfiConverterSequenceTypeNativeCap {
    static std::vector<NativeCap> lift(RustBuffer);
    static RustBuffer lower(const std::vector<NativeCap> &);
    static std::vector<NativeCap> read(RustStream &);
    static void write(RustStream &, const std::vector<NativeCap> &);
    static uint64_t allocation_size(const std::vector<NativeCap> &);
};

struct FfiConverterSequenceTypeOpItem {
    static std::vector<OpItem> lift(RustBuffer);
    static RustBuffer lower(const std::vector<OpItem> &);
    static std::vector<OpItem> read(RustStream &);
    static void write(RustStream &, const std::vector<OpItem> &);
    static uint64_t allocation_size(const std::vector<OpItem> &);
};

struct FfiConverterSequenceTypePositionReader {
    static std::vector<PositionReader> lift(RustBuffer);
    static RustBuffer lower(const std::vector<PositionReader> &);
    static std::vector<PositionReader> read(RustStream &);
    static void write(RustStream &, const std::vector<PositionReader> &);
    static uint64_t allocation_size(const std::vector<PositionReader> &);
};

struct FfiConverterSequenceTypePqzAnonAskedSigner {
    static std::vector<PqzAnonAskedSigner> lift(RustBuffer);
    static RustBuffer lower(const std::vector<PqzAnonAskedSigner> &);
    static std::vector<PqzAnonAskedSigner> read(RustStream &);
    static void write(RustStream &, const std::vector<PqzAnonAskedSigner> &);
    static uint64_t allocation_size(const std::vector<PqzAnonAskedSigner> &);
};

struct FfiConverterSequenceTypePqzAnonAttempt {
    static std::vector<PqzAnonAttempt> lift(RustBuffer);
    static RustBuffer lower(const std::vector<PqzAnonAttempt> &);
    static std::vector<PqzAnonAttempt> read(RustStream &);
    static void write(RustStream &, const std::vector<PqzAnonAttempt> &);
    static uint64_t allocation_size(const std::vector<PqzAnonAttempt> &);
};

struct FfiConverterSequenceTypePqzAnonAuditDeposit {
    static std::vector<PqzAnonAuditDeposit> lift(RustBuffer);
    static RustBuffer lower(const std::vector<PqzAnonAuditDeposit> &);
    static std::vector<PqzAnonAuditDeposit> read(RustStream &);
    static void write(RustStream &, const std::vector<PqzAnonAuditDeposit> &);
    static uint64_t allocation_size(const std::vector<PqzAnonAuditDeposit> &);
};

struct FfiConverterSequenceTypePqzAnonAuditSpend {
    static std::vector<PqzAnonAuditSpend> lift(RustBuffer);
    static RustBuffer lower(const std::vector<PqzAnonAuditSpend> &);
    static std::vector<PqzAnonAuditSpend> read(RustStream &);
    static void write(RustStream &, const std::vector<PqzAnonAuditSpend> &);
    static uint64_t allocation_size(const std::vector<PqzAnonAuditSpend> &);
};

struct FfiConverterSequenceTypePqzAnonNote {
    static std::vector<PqzAnonNote> lift(RustBuffer);
    static RustBuffer lower(const std::vector<PqzAnonNote> &);
    static std::vector<PqzAnonNote> read(RustStream &);
    static void write(RustStream &, const std::vector<PqzAnonNote> &);
    static uint64_t allocation_size(const std::vector<PqzAnonNote> &);
};

struct FfiConverterSequenceTypePqzAnonRelayer {
    static std::vector<PqzAnonRelayer> lift(RustBuffer);
    static RustBuffer lower(const std::vector<PqzAnonRelayer> &);
    static std::vector<PqzAnonRelayer> read(RustStream &);
    static void write(RustStream &, const std::vector<PqzAnonRelayer> &);
    static uint64_t allocation_size(const std::vector<PqzAnonRelayer> &);
};

struct FfiConverterSequenceTypePqzAnonSpend {
    static std::vector<PqzAnonSpend> lift(RustBuffer);
    static RustBuffer lower(const std::vector<PqzAnonSpend> &);
    static std::vector<PqzAnonSpend> read(RustStream &);
    static void write(RustStream &, const std::vector<PqzAnonSpend> &);
    static uint64_t allocation_size(const std::vector<PqzAnonSpend> &);
};

struct FfiConverterSequenceTypePqzAnonVersion {
    static std::vector<PqzAnonVersion> lift(RustBuffer);
    static RustBuffer lower(const std::vector<PqzAnonVersion> &);
    static std::vector<PqzAnonVersion> read(RustStream &);
    static void write(RustStream &, const std::vector<PqzAnonVersion> &);
    static uint64_t allocation_size(const std::vector<PqzAnonVersion> &);
};

struct FfiConverterSequenceTypePqzAuditLeg {
    static std::vector<PqzAuditLeg> lift(RustBuffer);
    static RustBuffer lower(const std::vector<PqzAuditLeg> &);
    static std::vector<PqzAuditLeg> read(RustStream &);
    static void write(RustStream &, const std::vector<PqzAuditLeg> &);
    static uint64_t allocation_size(const std::vector<PqzAuditLeg> &);
};

struct FfiConverterSequenceTypePqzBalance {
    static std::vector<PqzBalance> lift(RustBuffer);
    static RustBuffer lower(const std::vector<PqzBalance> &);
    static std::vector<PqzBalance> read(RustStream &);
    static void write(RustStream &, const std::vector<PqzBalance> &);
    static uint64_t allocation_size(const std::vector<PqzBalance> &);
};

struct FfiConverterSequenceTypePqzLeg {
    static std::vector<PqzLeg> lift(RustBuffer);
    static RustBuffer lower(const std::vector<PqzLeg> &);
    static std::vector<PqzLeg> read(RustStream &);
    static void write(RustStream &, const std::vector<PqzLeg> &);
    static uint64_t allocation_size(const std::vector<PqzLeg> &);
};

struct FfiConverterSequenceTypePqzReceived {
    static std::vector<PqzReceived> lift(RustBuffer);
    static RustBuffer lower(const std::vector<PqzReceived> &);
    static std::vector<PqzReceived> read(RustStream &);
    static void write(RustStream &, const std::vector<PqzReceived> &);
    static uint64_t allocation_size(const std::vector<PqzReceived> &);
};

struct FfiConverterSequenceTypePqzSecondAuditorEntry {
    static std::vector<PqzSecondAuditorEntry> lift(RustBuffer);
    static RustBuffer lower(const std::vector<PqzSecondAuditorEntry> &);
    static std::vector<PqzSecondAuditorEntry> read(RustStream &);
    static void write(RustStream &, const std::vector<PqzSecondAuditorEntry> &);
    static uint64_t allocation_size(const std::vector<PqzSecondAuditorEntry> &);
};

struct FfiConverterSequenceTypePqzShieldPayer {
    static std::vector<PqzShieldPayer> lift(RustBuffer);
    static RustBuffer lower(const std::vector<PqzShieldPayer> &);
    static std::vector<PqzShieldPayer> read(RustStream &);
    static void write(RustStream &, const std::vector<PqzShieldPayer> &);
    static uint64_t allocation_size(const std::vector<PqzShieldPayer> &);
};

struct FfiConverterSequenceTypePqzSignerConfig {
    static std::vector<PqzSignerConfig> lift(RustBuffer);
    static RustBuffer lower(const std::vector<PqzSignerConfig> &);
    static std::vector<PqzSignerConfig> read(RustStream &);
    static void write(RustStream &, const std::vector<PqzSignerConfig> &);
    static uint64_t allocation_size(const std::vector<PqzSignerConfig> &);
};

struct FfiConverterSequenceTypePqzStoreConfig {
    static std::vector<PqzStoreConfig> lift(RustBuffer);
    static RustBuffer lower(const std::vector<PqzStoreConfig> &);
    static std::vector<PqzStoreConfig> read(RustStream &);
    static void write(RustStream &, const std::vector<PqzStoreConfig> &);
    static uint64_t allocation_size(const std::vector<PqzStoreConfig> &);
};

struct FfiConverterSequenceTypePqzTaxChange {
    static std::vector<PqzTaxChange> lift(RustBuffer);
    static RustBuffer lower(const std::vector<PqzTaxChange> &);
    static std::vector<PqzTaxChange> read(RustStream &);
    static void write(RustStream &, const std::vector<PqzTaxChange> &);
    static uint64_t allocation_size(const std::vector<PqzTaxChange> &);
};

struct FfiConverterSequenceTypePqzTaxSentPayment {
    static std::vector<PqzTaxSentPayment> lift(RustBuffer);
    static RustBuffer lower(const std::vector<PqzTaxSentPayment> &);
    static std::vector<PqzTaxSentPayment> read(RustStream &);
    static void write(RustStream &, const std::vector<PqzTaxSentPayment> &);
    static uint64_t allocation_size(const std::vector<PqzTaxSentPayment> &);
};

struct FfiConverterSequenceTypePublicWrapFacts {
    static std::vector<PublicWrapFacts> lift(RustBuffer);
    static RustBuffer lower(const std::vector<PublicWrapFacts> &);
    static std::vector<PublicWrapFacts> read(RustStream &);
    static void write(RustStream &, const std::vector<PublicWrapFacts> &);
    static uint64_t allocation_size(const std::vector<PublicWrapFacts> &);
};

struct FfiConverterSequenceTypeReviewField {
    static std::vector<ReviewField> lift(RustBuffer);
    static RustBuffer lower(const std::vector<ReviewField> &);
    static std::vector<ReviewField> read(RustStream &);
    static void write(RustStream &, const std::vector<ReviewField> &);
    static uint64_t allocation_size(const std::vector<ReviewField> &);
};

struct FfiConverterSequenceTypeReviewItem {
    static std::vector<ReviewItem> lift(RustBuffer);
    static RustBuffer lower(const std::vector<ReviewItem> &);
    static std::vector<ReviewItem> read(RustStream &);
    static void write(RustStream &, const std::vector<ReviewItem> &);
    static uint64_t allocation_size(const std::vector<ReviewItem> &);
};

struct FfiConverterSequenceTypeSeedInfo {
    static std::vector<SeedInfo> lift(RustBuffer);
    static RustBuffer lower(const std::vector<SeedInfo> &);
    static std::vector<SeedInfo> read(RustStream &);
    static void write(RustStream &, const std::vector<SeedInfo> &);
    static uint64_t allocation_size(const std::vector<SeedInfo> &);
};

struct FfiConverterSequenceTypeStepGas {
    static std::vector<StepGas> lift(RustBuffer);
    static RustBuffer lower(const std::vector<StepGas> &);
    static std::vector<StepGas> read(RustStream &);
    static void write(RustStream &, const std::vector<StepGas> &);
    static uint64_t allocation_size(const std::vector<StepGas> &);
};

struct FfiConverterSequenceTypeTaxClassView {
    static std::vector<TaxClassView> lift(RustBuffer);
    static RustBuffer lower(const std::vector<TaxClassView> &);
    static std::vector<TaxClassView> read(RustStream &);
    static void write(RustStream &, const std::vector<TaxClassView> &);
    static uint64_t allocation_size(const std::vector<TaxClassView> &);
};

struct FfiConverterSequenceTypeTaxReceived {
    static std::vector<TaxReceived> lift(RustBuffer);
    static RustBuffer lower(const std::vector<TaxReceived> &);
    static std::vector<TaxReceived> read(RustStream &);
    static void write(RustStream &, const std::vector<TaxReceived> &);
    static uint64_t allocation_size(const std::vector<TaxReceived> &);
};

struct FfiConverterSequenceTypeTokenBalance {
    static std::vector<TokenBalance> lift(RustBuffer);
    static RustBuffer lower(const std::vector<TokenBalance> &);
    static std::vector<TokenBalance> read(RustStream &);
    static void write(RustStream &, const std::vector<TokenBalance> &);
    static uint64_t allocation_size(const std::vector<TokenBalance> &);
};

struct FfiConverterSequenceTypeTokenInfo {
    static std::vector<TokenInfo> lift(RustBuffer);
    static RustBuffer lower(const std::vector<TokenInfo> &);
    static std::vector<TokenInfo> read(RustStream &);
    static void write(RustStream &, const std::vector<TokenInfo> &);
    static uint64_t allocation_size(const std::vector<TokenInfo> &);
};

struct FfiConverterSequenceTypeUnsignedWrite {
    static std::vector<UnsignedWrite> lift(RustBuffer);
    static RustBuffer lower(const std::vector<UnsignedWrite> &);
    static std::vector<UnsignedWrite> read(RustStream &);
    static void write(RustStream &, const std::vector<UnsignedWrite> &);
    static uint64_t allocation_size(const std::vector<UnsignedWrite> &);
};

struct FfiConverterSequenceTypeUserProfileInfo {
    static std::vector<UserProfileInfo> lift(RustBuffer);
    static RustBuffer lower(const std::vector<UserProfileInfo> &);
    static std::vector<UserProfileInfo> read(RustStream &);
    static void write(RustStream &, const std::vector<UserProfileInfo> &);
    static uint64_t allocation_size(const std::vector<UserProfileInfo> &);
};

struct FfiConverterSequenceTypeZetherAnonAttempt {
    static std::vector<ZetherAnonAttempt> lift(RustBuffer);
    static RustBuffer lower(const std::vector<ZetherAnonAttempt> &);
    static std::vector<ZetherAnonAttempt> read(RustStream &);
    static void write(RustStream &, const std::vector<ZetherAnonAttempt> &);
    static uint64_t allocation_size(const std::vector<ZetherAnonAttempt> &);
};

struct FfiConverterSequenceTypeZetherAnonAuditDeposit {
    static std::vector<ZetherAnonAuditDeposit> lift(RustBuffer);
    static RustBuffer lower(const std::vector<ZetherAnonAuditDeposit> &);
    static std::vector<ZetherAnonAuditDeposit> read(RustStream &);
    static void write(RustStream &, const std::vector<ZetherAnonAuditDeposit> &);
    static uint64_t allocation_size(const std::vector<ZetherAnonAuditDeposit> &);
};

struct FfiConverterSequenceTypeZetherAnonAuditSpend {
    static std::vector<ZetherAnonAuditSpend> lift(RustBuffer);
    static RustBuffer lower(const std::vector<ZetherAnonAuditSpend> &);
    static std::vector<ZetherAnonAuditSpend> read(RustStream &);
    static void write(RustStream &, const std::vector<ZetherAnonAuditSpend> &);
    static uint64_t allocation_size(const std::vector<ZetherAnonAuditSpend> &);
};

struct FfiConverterSequenceTypeZetherAnonCredit {
    static std::vector<ZetherAnonCredit> lift(RustBuffer);
    static RustBuffer lower(const std::vector<ZetherAnonCredit> &);
    static std::vector<ZetherAnonCredit> read(RustStream &);
    static void write(RustStream &, const std::vector<ZetherAnonCredit> &);
    static uint64_t allocation_size(const std::vector<ZetherAnonCredit> &);
};

struct FfiConverterSequenceTypeZetherAnonNote {
    static std::vector<ZetherAnonNote> lift(RustBuffer);
    static RustBuffer lower(const std::vector<ZetherAnonNote> &);
    static std::vector<ZetherAnonNote> read(RustStream &);
    static void write(RustStream &, const std::vector<ZetherAnonNote> &);
    static uint64_t allocation_size(const std::vector<ZetherAnonNote> &);
};

struct FfiConverterSequenceTypeZetherAnonRelayer {
    static std::vector<ZetherAnonRelayer> lift(RustBuffer);
    static RustBuffer lower(const std::vector<ZetherAnonRelayer> &);
    static std::vector<ZetherAnonRelayer> read(RustStream &);
    static void write(RustStream &, const std::vector<ZetherAnonRelayer> &);
    static uint64_t allocation_size(const std::vector<ZetherAnonRelayer> &);
};

struct FfiConverterSequenceTypeZetherAnonTaxCredit {
    static std::vector<ZetherAnonTaxCredit> lift(RustBuffer);
    static RustBuffer lower(const std::vector<ZetherAnonTaxCredit> &);
    static std::vector<ZetherAnonTaxCredit> read(RustStream &);
    static void write(RustStream &, const std::vector<ZetherAnonTaxCredit> &);
    static uint64_t allocation_size(const std::vector<ZetherAnonTaxCredit> &);
};

struct FfiConverterSequenceTypeZetherAnonTaxPayment {
    static std::vector<ZetherAnonTaxPayment> lift(RustBuffer);
    static RustBuffer lower(const std::vector<ZetherAnonTaxPayment> &);
    static std::vector<ZetherAnonTaxPayment> read(RustStream &);
    static void write(RustStream &, const std::vector<ZetherAnonTaxPayment> &);
    static uint64_t allocation_size(const std::vector<ZetherAnonTaxPayment> &);
};

struct FfiConverterSequenceTypeZetherAnonVersion {
    static std::vector<ZetherAnonVersion> lift(RustBuffer);
    static RustBuffer lower(const std::vector<ZetherAnonVersion> &);
    static std::vector<ZetherAnonVersion> read(RustStream &);
    static void write(RustStream &, const std::vector<ZetherAnonVersion> &);
    static uint64_t allocation_size(const std::vector<ZetherAnonVersion> &);
};

struct FfiConverterSequenceTypeZetherAuditLeg {
    static std::vector<ZetherAuditLeg> lift(RustBuffer);
    static RustBuffer lower(const std::vector<ZetherAuditLeg> &);
    static std::vector<ZetherAuditLeg> read(RustStream &);
    static void write(RustStream &, const std::vector<ZetherAuditLeg> &);
    static uint64_t allocation_size(const std::vector<ZetherAuditLeg> &);
};

struct FfiConverterSequenceTypeZetherLeg {
    static std::vector<ZetherLeg> lift(RustBuffer);
    static RustBuffer lower(const std::vector<ZetherLeg> &);
    static std::vector<ZetherLeg> read(RustStream &);
    static void write(RustStream &, const std::vector<ZetherLeg> &);
    static uint64_t allocation_size(const std::vector<ZetherLeg> &);
};

struct FfiConverterSequenceTypeZetherPaymentAuditor {
    static std::vector<ZetherPaymentAuditor> lift(RustBuffer);
    static RustBuffer lower(const std::vector<ZetherPaymentAuditor> &);
    static std::vector<ZetherPaymentAuditor> read(RustStream &);
    static void write(RustStream &, const std::vector<ZetherPaymentAuditor> &);
    static uint64_t allocation_size(const std::vector<ZetherPaymentAuditor> &);
};

struct FfiConverterSequenceTypeZetherReceived {
    static std::vector<ZetherReceived> lift(RustBuffer);
    static RustBuffer lower(const std::vector<ZetherReceived> &);
    static std::vector<ZetherReceived> read(RustStream &);
    static void write(RustStream &, const std::vector<ZetherReceived> &);
    static uint64_t allocation_size(const std::vector<ZetherReceived> &);
};

struct FfiConverterSequenceTypeZetherSecondAuditorEntry {
    static std::vector<ZetherSecondAuditorEntry> lift(RustBuffer);
    static RustBuffer lower(const std::vector<ZetherSecondAuditorEntry> &);
    static std::vector<ZetherSecondAuditorEntry> read(RustStream &);
    static void write(RustStream &, const std::vector<ZetherSecondAuditorEntry> &);
    static uint64_t allocation_size(const std::vector<ZetherSecondAuditorEntry> &);
};

struct FfiConverterSequenceTypeZetherTaxChange {
    static std::vector<ZetherTaxChange> lift(RustBuffer);
    static RustBuffer lower(const std::vector<ZetherTaxChange> &);
    static std::vector<ZetherTaxChange> read(RustStream &);
    static void write(RustStream &, const std::vector<ZetherTaxChange> &);
    static uint64_t allocation_size(const std::vector<ZetherTaxChange> &);
};

struct FfiConverterSequenceTypeZetherTaxReceived {
    static std::vector<ZetherTaxReceived> lift(RustBuffer);
    static RustBuffer lower(const std::vector<ZetherTaxReceived> &);
    static std::vector<ZetherTaxReceived> read(RustStream &);
    static void write(RustStream &, const std::vector<ZetherTaxReceived> &);
    static uint64_t allocation_size(const std::vector<ZetherTaxReceived> &);
};

struct FfiConverterSequenceTypeZetherTaxSentPayment {
    static std::vector<ZetherTaxSentPayment> lift(RustBuffer);
    static RustBuffer lower(const std::vector<ZetherTaxSentPayment> &);
    static std::vector<ZetherTaxSentPayment> read(RustStream &);
    static void write(RustStream &, const std::vector<ZetherTaxSentPayment> &);
    static uint64_t allocation_size(const std::vector<ZetherTaxSentPayment> &);
};

struct FfiConverterSequenceAccountRow {
    static std::vector<AccountRow> lift(RustBuffer);
    static RustBuffer lower(const std::vector<AccountRow> &);
    static std::vector<AccountRow> read(RustStream &);
    static void write(RustStream &, const std::vector<AccountRow> &);
    static uint64_t allocation_size(const std::vector<AccountRow> &);
};

struct FfiConverterSequenceAnonReceiveStep {
    static std::vector<AnonReceiveStep> lift(RustBuffer);
    static RustBuffer lower(const std::vector<AnonReceiveStep> &);
    static std::vector<AnonReceiveStep> read(RustStream &);
    static void write(RustStream &, const std::vector<AnonReceiveStep> &);
    static uint64_t allocation_size(const std::vector<AnonReceiveStep> &);
};

struct FfiConverterSequenceAnonReceiveTerm {
    static std::vector<AnonReceiveTerm> lift(RustBuffer);
    static RustBuffer lower(const std::vector<AnonReceiveTerm> &);
    static std::vector<AnonReceiveTerm> read(RustStream &);
    static void write(RustStream &, const std::vector<AnonReceiveTerm> &);
    static uint64_t allocation_size(const std::vector<AnonReceiveTerm> &);
};

struct FfiConverterSequenceDelaySentence {
    static std::vector<DelaySentence> lift(RustBuffer);
    static RustBuffer lower(const std::vector<DelaySentence> &);
    static std::vector<DelaySentence> read(RustStream &);
    static void write(RustStream &, const std::vector<DelaySentence> &);
    static uint64_t allocation_size(const std::vector<DelaySentence> &);
};

struct FfiConverterSequenceEvent {
    static std::vector<Event> lift(RustBuffer);
    static RustBuffer lower(const std::vector<Event> &);
    static std::vector<Event> read(RustStream &);
    static void write(RustStream &, const std::vector<Event> &);
    static uint64_t allocation_size(const std::vector<Event> &);
};

struct FfiConverterSequencePqzAnonOwedExit {
    static std::vector<PqzAnonOwedExit> lift(RustBuffer);
    static RustBuffer lower(const std::vector<PqzAnonOwedExit> &);
    static std::vector<PqzAnonOwedExit> read(RustStream &);
    static void write(RustStream &, const std::vector<PqzAnonOwedExit> &);
    static uint64_t allocation_size(const std::vector<PqzAnonOwedExit> &);
};

struct FfiConverterSequencePublicWrapWarning {
    static std::vector<PublicWrapWarning> lift(RustBuffer);
    static RustBuffer lower(const std::vector<PublicWrapWarning> &);
    static std::vector<PublicWrapWarning> read(RustStream &);
    static void write(RustStream &, const std::vector<PublicWrapWarning> &);
    static uint64_t allocation_size(const std::vector<PublicWrapWarning> &);
};

struct FfiConverterSequenceTaxDifference {
    static std::vector<TaxDifference> lift(RustBuffer);
    static RustBuffer lower(const std::vector<TaxDifference> &);
    static std::vector<TaxDifference> read(RustStream &);
    static void write(RustStream &, const std::vector<TaxDifference> &);
    static uint64_t allocation_size(const std::vector<TaxDifference> &);
};

struct FfiConverterSequenceTaxFitOffer {
    static std::vector<TaxFitOffer> lift(RustBuffer);
    static RustBuffer lower(const std::vector<TaxFitOffer> &);
    static std::vector<TaxFitOffer> read(RustStream &);
    static void write(RustStream &, const std::vector<TaxFitOffer> &);
    static uint64_t allocation_size(const std::vector<TaxFitOffer> &);
};

struct FfiConverterSequenceTypeMsigSlot {
    static std::vector<MsigSlot> lift(RustBuffer);
    static RustBuffer lower(const std::vector<MsigSlot> &);
    static std::vector<MsigSlot> read(RustStream &);
    static void write(RustStream &, const std::vector<MsigSlot> &);
    static uint64_t allocation_size(const std::vector<MsigSlot> &);
};

struct FfiConverterSequenceTypeZetherAnonAuditLeg {
    static std::vector<ZetherAnonAuditLeg> lift(RustBuffer);
    static RustBuffer lower(const std::vector<ZetherAnonAuditLeg> &);
    static std::vector<ZetherAnonAuditLeg> read(RustStream &);
    static void write(RustStream &, const std::vector<ZetherAnonAuditLeg> &);
    static uint64_t allocation_size(const std::vector<ZetherAnonAuditLeg> &);
};

struct FfiConverterMapStringTypeChainSettings {
    static std::unordered_map<std::string, ChainSettings> lift(RustBuffer);
    static RustBuffer lower(const std::unordered_map<std::string, ChainSettings> &);
    static std::unordered_map<std::string, ChainSettings> read(RustStream &);
    static void write(RustStream &, const std::unordered_map<std::string, ChainSettings> &);
    static uint64_t allocation_size(const std::unordered_map<std::string, ChainSettings> &);
};
typedef struct FfiConverterBool FfiConverterTypeAllowOpaqueCall;
typedef struct FfiConverterAnonExclusionValue FfiConverterTypeAnonExclusion;
typedef struct FfiConverterMapStringTypeChainSettings FfiConverterTypeChainSettingsMap;
typedef struct FfiConverterBool FfiConverterTypeConfirmDeleteUnbacked;
typedef struct FfiConverterBool FfiConverterTypeConfirmDeleteUnreadable;
typedef struct FfiConverterBool FfiConverterTypeConfirmPurgeTombstones;
typedef struct FfiConverterBool FfiConverterTypeConfirmRebuildIndex;
typedef struct FfiConverterMsigSlotValue FfiConverterTypeMsigSlot;
typedef struct FfiConverterString FfiConverterTypeSecret;
typedef struct FfiConverterString FfiConverterTypeValue;
typedef struct FfiConverterTypeZetherAnonAuditLegValue FfiConverterTypeZetherAnonAuditLeg;
} // namespace uniffi

/**
 * The account rows' JSON (the keystore's form).
 */
std::string accounts_json(const std::vector<AccountRow> &rows);
/**
 * The binding surface's version this library was built with (spec §16.3).
 */
uint32_t api_version();
/**
 * This library's feature bits (spec §3.3).
 */
uint64_t features();
/**
 * No gas rows.
 */
GasRows gas_rows_default();
/**
 * A gas table file (spec §13.3), parsed and checked.
 */
GasTable gas_table_parse(const std::string &text);
/**
 * Whether `s` is a UUID v4 (a seed's or an account's id).
 */
bool is_uuid4(const std::string &s);
/**
 * Whether `label` is a valid seed label (spec §6.1).
 */
bool label_ok(const std::string &label);
/**
 * The default limits (spec §4).
 */
Limits limits_default();
/**
 * An `msig` structure: members sorted by id, the threshold checked (spec §7).
 */
MsigStructureArgs msig_structure(const std::vector<MsigMemberArgs> &members, uint16_t threshold);
/**
 * An `msig` structure's UA.
 */
std::string msig_structure_ua(const MsigStructureArgs &args);
/**
 * Whether `label` is a valid new seed label (NFC, spec §6.1).
 */
bool new_label_ok(const std::string &label);
/**
 * Whether an operation's state is final.
 */
bool op_state_is_terminal(OpState state);
/**
 * No registration attributes (no PQZ key, no KEM key).
 */
RegisterAttrs register_attrs_default();
/**
 * A registration blob from its JSON (spec §7.1).
 */
RegistrationBlob registration_blob_from_json(const std::string &text);
/**
 * A registration blob's JSON (spec §7.1).
 */
std::string registration_blob_to_json(const RegistrationBlob &blob);
/**
 * The revision of an item's bytes: its top-level JSON `rev`, else `u64::MAX`.
 */
uint64_t rev_of(const std::vector<uint8_t> &bytes);
/**
 * A secret's id for the C copy calls.
 */
uint64_t secret_id(const std::shared_ptr<SecretBytes> &s);
/**
 * A secret's length in bytes.
 */
uint32_t secret_len(const std::shared_ptr<SecretBytes> &s);
/**
 * A new secret of `len` zero bytes (16 MiB at most); its bytes move only through the C copy calls by [`secret_id`].
 */
std::shared_ptr<SecretBytes> secret_new(uint32_t len);
/**
 * A signed operation's hand-off blob from its JSON (spec §27.5 (c)).
 */
SignedOpBlob signed_op_blob_from_json(const std::string &text);
/**
 * A hand-off blob's JSON (spec §27.5 (c)).
 */
std::string signed_op_blob_to_json(const SignedOpBlob &blob);
/**
 * A `SmartKeyAccount`'s address before its deployment (spec §7).
 */
std::string smart_account_address(const std::string &factory, const std::string &implementation, const SubjectKeyArgs &first_key, const std::string &guardian);
/**
 * The default store policy of an item (spec §6.9).
 */
StorePolicy store_policy_default();
/**
 * A secp256k1 subject key from its address.
 */
SubjectKeyArgs subject_key_args_secp256k1(const std::string &address);
/**
 * The target of a key write of the UA (`UaLine::key_target`, §12): its holder.
 */
std::string ua_line_key_target(const UaLine &line);
/**
 * The target of a PQZ write of the UA (`UaLine::pqz_target`, §12): its PQZ home; `PqzHomeNone` where the walk has none.
 */
std::string ua_line_pqz_target(const UaLine &line);
/**
 * [`user_profiles_new`] over a sync authenticator; blocks the calling thread (never a UI thread).
 */
std::shared_ptr<UserProfiles> user_profiles_new_blocking(const ProfilesConfig &config, std::shared_ptr<ProfileKeychain> keychain, std::shared_ptr<SyncAuthenticator> authenticator);
/**
 * Opens the SDK (spec §4) over the app's sync store and authenticator; blocks the calling thread (never a UI thread).
 */
std::shared_ptr<Sdk> open_blocking(const BindingConfig &config, const std::shared_ptr<SyncStore> &store, std::shared_ptr<SyncAuthenticator> authenticator);
} // namespace scaas_sdk