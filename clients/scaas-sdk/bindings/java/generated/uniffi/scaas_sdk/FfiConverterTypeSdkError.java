package uniffi.scaas_sdk;


public enum FfiConverterTypeSdkError implements FfiConverterRustBuffer<SdkException> {
    INSTANCE;

    @Override
    public SdkException read(java.nio.ByteBuffer buf) {
        return switch(buf.getInt()) {
            case 1 -> new SdkException.Argument(FfiConverterString.INSTANCE.read(buf));
            case 2 -> new SdkException.VaultVersion(FfiConverterString.INSTANCE.read(buf));
            case 3 -> new SdkException.VaultFormat(FfiConverterString.INSTANCE.read(buf));
            case 4 -> new SdkException.VaultIo(FfiConverterString.INSTANCE.read(buf));
            case 5 -> new SdkException.StoreConflict(FfiConverterString.INSTANCE.read(buf));
            case 6 -> new SdkException.KeystoreMismatch(FfiConverterString.INSTANCE.read(buf));
            case 7 -> new SdkException.KeystoreRollback(FfiConverterString.INSTANCE.read(buf));
            case 8 -> new SdkException.AccountUnverified(FfiConverterString.INSTANCE.read(buf));
            case 9 -> new SdkException.SeedUnknown(FfiConverterString.INSTANCE.read(buf));
            case 10 -> new SdkException.SeedExists(FfiConverterString.INSTANCE.read(buf));
            case 11 -> new SdkException.LabelTaken(FfiConverterString.INSTANCE.read(buf));
            case 12 -> new SdkException.ConfirmationMissing(FfiConverterString.INSTANCE.read(buf));
            case 13 -> new SdkException.MnemonicInvalid(FfiConverterString.INSTANCE.read(buf));
            case 14 -> new SdkException.VaultPassphraseWeak(FfiConverterString.INSTANCE.read(buf));
            case 15 -> new SdkException.DerivationPassphraseShort(FfiConverterString.INSTANCE.read(buf));
            case 16 -> new SdkException.OriginSignature(FfiConverterString.INSTANCE.read(buf));
            case 17 -> new SdkException.AuthenticatorRefused(FfiConverterString.INSTANCE.read(buf));
            case 18 -> new SdkException.ChainUnknown(FfiConverterString.INSTANCE.read(buf));
            case 19 -> new SdkException.ChainProfileMismatch(FfiConverterString.INSTANCE.read(buf));
            case 20 -> new SdkException.FeatureMissing(FfiConverterString.INSTANCE.read(buf));
            case 21 -> new SdkException.PreparedStale(FfiConverterString.INSTANCE.read(buf));
            case 22 -> new SdkException.PreparedUnknown(FfiConverterString.INSTANCE.read(buf));
            case 23 -> new SdkException.OpaqueCallRefused(FfiConverterString.INSTANCE.read(buf));
            case 24 -> new SdkException.FeeAboveCap(FfiConverterString.INSTANCE.read(buf));
            case 25 -> new SdkException.GasAboveTxCap(FfiConverterString.INSTANCE.read(buf));
            case 26 -> new SdkException.PayerDelegated(FfiConverterString.INSTANCE.read(buf));
            case 27 -> new SdkException.SubmitPathNone(FfiConverterString.INSTANCE.read(buf));
            case 28 -> new SdkException.VerdictRefused(FfiConverterString.INSTANCE.read(buf));
            case 29 -> new SdkException.TxTypeRefused(FfiConverterString.INSTANCE.read(buf));
            case 30 -> new SdkException.KindDisabled(FfiConverterString.INSTANCE.read(buf));
            case 31 -> new SdkException.RawDigestRefused(FfiConverterString.INSTANCE.read(buf));
            case 32 -> new SdkException.AppDomainRefused(FfiConverterString.INSTANCE.read(buf));
            case 33 -> new SdkException.AppPurposeRefused(FfiConverterString.INSTANCE.read(buf));
            case 34 -> new SdkException.AppSaltMismatch(FfiConverterString.INSTANCE.read(buf));
            case 35 -> new SdkException.AppHandleForeign(FfiConverterString.INSTANCE.read(buf));
            case 36 -> new SdkException.AppLabelRefused(FfiConverterString.INSTANCE.read(buf));
            case 37 -> new SdkException.AppKeyUsage(FfiConverterString.INSTANCE.read(buf));
            case 38 -> new SdkException.AppArenaFull(FfiConverterString.INSTANCE.read(buf));
            case 39 -> new SdkException.KemKeyGone(FfiConverterString.INSTANCE.read(buf));
            case 40 -> new SdkException.ReceiverUnregistered(FfiConverterString.INSTANCE.read(buf));
            case 41 -> new SdkException.RegistrationUaMismatch(FfiConverterString.INSTANCE.read(buf));
            case 42 -> new SdkException.RegistrationKindDisabled(FfiConverterString.INSTANCE.read(buf));
            case 43 -> new SdkException.RegistrationPopInvalid(FfiConverterString.INSTANCE.read(buf));
            case 44 -> new SdkException.RegistrationKemMissing(FfiConverterString.INSTANCE.read(buf));
            case 45 -> new SdkException.AbiMismatch(FfiConverterString.INSTANCE.read(buf));
            case 46 -> new SdkException.Internal(FfiConverterString.INSTANCE.read(buf));
            case 47 -> new SdkException.AccountExists(FfiConverterString.INSTANCE.read(buf));
            case 48 -> new SdkException.GasUnquoted(FfiConverterString.INSTANCE.read(buf));
            case 49 -> new SdkException.ValidUntilRefused(FfiConverterString.INSTANCE.read(buf));
            case 50 -> new SdkException.TokenUncatalogued(FfiConverterString.INSTANCE.read(buf));
            case 51 -> new SdkException.LegKeyMismatch(FfiConverterString.INSTANCE.read(buf));
            case 52 -> new SdkException.SignerNotAccountKey(FfiConverterString.INSTANCE.read(buf));
            case 53 -> new SdkException.PqzOpeningUnsupported(FfiConverterString.INSTANCE.read(buf));
            case 54 -> new SdkException.MsigSlotInactive(FfiConverterString.INSTANCE.read(buf));
            case 55 -> new SdkException.GasSigBytesMissing(FfiConverterString.INSTANCE.read(buf));
            case 56 -> new SdkException.SignedGasAboveCap(FfiConverterString.INSTANCE.read(buf));
            case 57 -> new SdkException.GasItemUnpaired(FfiConverterString.INSTANCE.read(buf));
            case 58 -> new SdkException.GasItemUnknown(FfiConverterString.INSTANCE.read(buf));
            case 59 -> new SdkException.GasCountUnknown(FfiConverterString.INSTANCE.read(buf));
            case 60 -> new SdkException.BlsMultiBelowThreshold(FfiConverterString.INSTANCE.read(buf));
            case 61 -> new SdkException.GasFieldUnknown(FfiConverterString.INSTANCE.read(buf));
            case 62 -> new SdkException.RegistrationVerifyOnly(FfiConverterString.INSTANCE.read(buf));
            case 63 -> new SdkException.UaUnregistered(FfiConverterString.INSTANCE.read(buf));
            case 64 -> new SdkException.PqzHomeNone(FfiConverterString.INSTANCE.read(buf));
            case 65 -> new SdkException.DexNotListed(FfiConverterString.INSTANCE.read(buf));
            case 66 -> new SdkException.PqzAuditorNative(FfiConverterString.INSTANCE.read(buf));
            case 67 -> new SdkException.GasAboveBlockShare(FfiConverterString.INSTANCE.read(buf));
            case 68 -> new SdkException.ImportKindRefused(FfiConverterString.INSTANCE.read(buf));
            case 69 -> new SdkException.ImportNotPayee(FfiConverterString.INSTANCE.read(buf));
            case 70 -> new SdkException.ImportRelayerBound(FfiConverterString.INSTANCE.read(buf));
            case 71 -> new SdkException.ImportFeeRefused(FfiConverterString.INSTANCE.read(buf));
            case 72 -> new SdkException.ImportExpired(FfiConverterString.INSTANCE.read(buf));
            case 73 -> new SdkException.ImportConsumed(FfiConverterString.INSTANCE.read(buf));
            case 74 -> new SdkException.ImportedOpRefused(FfiConverterString.INSTANCE.read(buf));
            case 75 -> new SdkException.PayerUnavailable(FfiConverterString.INSTANCE.read(buf));
            case 76 -> new SdkException.PaymentRequired(FfiConverterString.INSTANCE.read(buf));
            case 77 -> new SdkException.UploadRejected(FfiConverterString.INSTANCE.read(buf));
            case 78 -> new SdkException.UploadUnsettled(FfiConverterString.INSTANCE.read(buf));
            case 79 -> new SdkException.ArweaveItem(FfiConverterString.INSTANCE.read(buf));
            case 80 -> new SdkException.FileTooLarge(FfiConverterString.INSTANCE.read(buf));
            case 81 -> new SdkException.FileHashMismatch(FfiConverterString.INSTANCE.read(buf));
            case 82 -> new SdkException.Cancelled(FfiConverterString.INSTANCE.read(buf));
            case 83 -> new SdkException.ProfileInUse(FfiConverterString.INSTANCE.read(buf));
            case 84 -> new SdkException.ProfileOpen(FfiConverterString.INSTANCE.read(buf));
            case 85 -> new SdkException.ProfileUnknown(FfiConverterString.INSTANCE.read(buf));
            case 86 -> new SdkException.ProfileNameTaken(FfiConverterString.INSTANCE.read(buf));
            case 87 -> new SdkException.ProfileNameInvalid(FfiConverterString.INSTANCE.read(buf));
            case 88 -> new SdkException.ProfileLimit(FfiConverterString.INSTANCE.read(buf));
            case 89 -> new SdkException.ProfileHiddenLimit(FfiConverterString.INSTANCE.read(buf));
            case 90 -> new SdkException.ProfilePartFull(FfiConverterString.INSTANCE.read(buf));
            case 91 -> new SdkException.ProfileRootUnsafe(FfiConverterString.INSTANCE.read(buf));
            case 92 -> new SdkException.ProfilePassphraseRequired(FfiConverterString.INSTANCE.read(buf));
            case 93 -> new SdkException.ProfilePassphraseWeak(FfiConverterString.INSTANCE.read(buf));
            case 94 -> new SdkException.ProfileFormat(FfiConverterString.INSTANCE.read(buf));
            case 95 -> new SdkException.ProfileVersion(FfiConverterString.INSTANCE.read(buf));
            case 96 -> new SdkException.ProfileKdfTooLarge(FfiConverterString.INSTANCE.read(buf));
            case 97 -> new SdkException.ProfileKdfOutOfMemory(FfiConverterString.INSTANCE.read(buf));
            case 98 -> new SdkException.ProfileSearchTooLarge(FfiConverterString.INSTANCE.read(buf));
            case 99 -> new SdkException.ProfileImportOpen(FfiConverterString.INSTANCE.read(buf));
            case 100 -> new SdkException.ProfileExportTooLarge(FfiConverterString.INSTANCE.read(buf));
            case 101 -> new SdkException.ProfileLocked(FfiConverterString.INSTANCE.read(buf));
            case 102 -> new SdkException.ProfileBusy(FfiConverterString.INSTANCE.read(buf));
            case 103 -> new SdkException.KeyLocked(FfiConverterString.INSTANCE.read(buf));
            case 104 -> new SdkException.ProfileRollback(FfiConverterString.INSTANCE.read(buf));
            case 105 -> new SdkException.ProfileDamaged(FfiConverterString.INSTANCE.read(buf));
            case 106 -> new SdkException.ProfileHiddenAmbiguous(FfiConverterString.INSTANCE.read(buf));
            case 107 -> new SdkException.CredentialMissing(FfiConverterString.INSTANCE.read(buf));
            case 108 -> new SdkException.CredentialFileReadable(FfiConverterString.INSTANCE.read(buf));
            case 109 -> new SdkException.UnderlyingFeeOnTop(FfiConverterString.INSTANCE.read(buf));
            case 110 -> new SdkException.PublicWrapsUnfinished(FfiConverterString.INSTANCE.read(buf));
            case 111 -> new SdkException.LaneCommitted(FfiConverterString.INSTANCE.read(buf));
            case 112 -> new SdkException.QrMalformed(FfiConverterString.INSTANCE.read(buf));
            case 113 -> new SdkException.QrSignatureInvalid(FfiConverterString.INSTANCE.read(buf));
            case 114 -> new SdkException.QrExpired(FfiConverterString.INSTANCE.read(buf));
            case 115 -> new SdkException.QrPayerMismatch(FfiConverterString.INSTANCE.read(buf));
            case 116 -> new SdkException.QrTokenNotAllowed(FfiConverterString.INSTANCE.read(buf));
            case 117 -> new SdkException.QrFieldUnknown(FfiConverterString.INSTANCE.read(buf));
            case 118 -> new SdkException.QrAmountNotAllowed(FfiConverterString.INSTANCE.read(buf));
            case 119 -> new SdkException.QrAmountNotScaled(FfiConverterString.INSTANCE.read(buf));
            case 120 -> new SdkException.InvoiceUnsigned(FfiConverterString.INSTANCE.read(buf));
            case 121 -> new SdkException.TaxReadUnconfirmed(FfiConverterString.INSTANCE.read(buf));
            case 122 -> new SdkException.PoolSpendEventUnknown(FfiConverterString.INSTANCE.read(buf));
            case 123 -> new SdkException.AnonDepositUnavailable(FfiConverterString.INSTANCE.read(buf));
            case 124 -> new SdkException.AnonPayeeDepositUnfit(FfiConverterString.INSTANCE.read(buf));
            case 125 -> new SdkException.AnonBlockTooSmall(FfiConverterString.INSTANCE.read(buf));
            case 126 -> new SdkException.AnonContinuationUnfit(FfiConverterString.INSTANCE.read(buf));
            case 127 -> new SdkException.AnonExitUnfit(FfiConverterString.INSTANCE.read(buf));
            case 128 -> new SdkException.NoFittingPath(FfiConverterString.INSTANCE.read(buf));
            case 129 -> new SdkException.RecipientUnverified(FfiConverterString.INSTANCE.read(buf));
            case 130 -> new SdkException.ProofNotValid(FfiConverterString.INSTANCE.read(buf));
            case 131 -> new SdkException.HandoffMismatch(FfiConverterString.INSTANCE.read(buf));
            case 132 -> new SdkException.AuditorNotListed(FfiConverterString.INSTANCE.read(buf));
            case 133 -> new SdkException.AuditorNotAssigned(FfiConverterString.INSTANCE.read(buf));
            case 134 -> new SdkException.PaymentLanded(FfiConverterString.INSTANCE.read(buf));
            case 135 -> new SdkException.KemKeyNotOwn(FfiConverterString.INSTANCE.read(buf));
            case 136 -> new SdkException.KemVersionDedicated(FfiConverterString.INSTANCE.read(buf));
            case 137 -> new SdkException.KemDedicationsUnconfirmed(FfiConverterString.INSTANCE.read(buf));
            case 138 -> new SdkException.AnonRequestForeign(FfiConverterString.INSTANCE.read(buf));
            case 139 -> new SdkException.AnonRequestNone(FfiConverterString.INSTANCE.read(buf));
            case 140 -> new SdkException.AnonRequestUnverified(FfiConverterString.INSTANCE.read(buf));
            case 141 -> new SdkException.KemHashMismatch(FfiConverterString.INSTANCE.read(buf));
            case 142 -> new SdkException.AspListRefused(FfiConverterString.INSTANCE.read(buf));
            case 143 -> new SdkException.OpeningRefused(FfiConverterString.INSTANCE.read(buf));
            case 144 -> new SdkException.CustodyAttestationRefused(FfiConverterString.INSTANCE.read(buf));
            case 145 -> new SdkException.AnonTierRefused(FfiConverterString.INSTANCE.read(buf));
            case 146 -> new SdkException.RegistryReleaseUnsupported(FfiConverterString.INSTANCE.read(buf));
            case 147 -> new SdkException.ViewKeyCheckUnconfirmed(FfiConverterString.INSTANCE.read(buf));
            case 148 -> new SdkException.AnonRecipientKeyMismatch(FfiConverterString.INSTANCE.read(buf));
            case 149 -> new SdkException.NoFreeRelayer(FfiConverterString.INSTANCE.read(buf));
            case 150 -> new SdkException.TaxRefusalStands(FfiConverterString.INSTANCE.read(buf));
            case 151 -> new SdkException.RollOverNeeded(FfiConverterString.INSTANCE.read(buf));
            case 152 -> new SdkException.PoolReleaseUnsupported(FfiConverterString.INSTANCE.read(buf));
            case 153 -> new SdkException.PoolIndexRefused(FfiConverterString.INSTANCE.read(buf));
            case 154 -> new SdkException.PaymentNonceSpent(FfiConverterString.INSTANCE.read(buf));
            case 155 -> new SdkException.StateFull(FfiConverterString.INSTANCE.read(buf));
            case 156 -> new SdkException.PayoutBundleNotCurrent(FfiConverterString.INSTANCE.read(buf));
            case 157 -> new SdkException.PayoutBundleRequired(FfiConverterString.INSTANCE.read(buf));
            case 158 -> new SdkException.PayoutBundleMismatch(FfiConverterString.INSTANCE.read(buf));
            case 159 -> new SdkException.SignerPathUnconfigured(FfiConverterString.INSTANCE.read(buf));
            case 160 -> new SdkException.AuditExportVersion(FfiConverterString.INSTANCE.read(buf));
            case 161 -> new SdkException.MsigDexFormRefused(FfiConverterString.INSTANCE.read(buf));
            case 162 -> new SdkException.ReceiverKindNotAccepted(FfiConverterString.INSTANCE.read(buf));
            case 163 -> new SdkException.TokenKeyExposureNotAccepted(FfiConverterString.INSTANCE.read(buf));
            case 164 -> new SdkException.RequestAuthDue(FfiConverterString.INSTANCE.read(buf));
            case 165 -> new SdkException.RequestAuthRefused(FfiConverterString.INSTANCE.read(buf));
            case 166 -> new SdkException.QrDigestMismatch(FfiConverterString.INSTANCE.read(buf));
            case 167 -> new SdkException.SecondAuditorRequired(FfiConverterString.INSTANCE.read(buf));
            case 168 -> new SdkException.SecondAuditorFormUnsupported(FfiConverterString.INSTANCE.read(buf));
            case 169 -> new SdkException.TxExceedsChainLimit(FfiConverterString.INSTANCE.read(buf));
            case 170 -> new SdkException.PayIdPaid(FfiConverterString.INSTANCE.read(buf));
            case 171 -> new SdkException.RegistrationPqzKeyInUse(FfiConverterString.INSTANCE.read(buf));
            case 172 -> new SdkException.SecondAuditorKeyMissing(FfiConverterString.INSTANCE.read(buf));
            case 173 -> new SdkException.SecondAuditorAsParty(FfiConverterString.INSTANCE.read(buf));
            case 174 -> new SdkException.HiddenFeeUnfit(FfiConverterString.INSTANCE.read(buf));
            case 175 -> new SdkException.SecondAuditorPayeesOverCap(FfiConverterString.INSTANCE.read(buf));
            case 176 -> new SdkException.OpUnsupported(FfiConverterString.INSTANCE.read(buf));
            case 177 -> new SdkException.QuoteRaised(FfiConverterString.INSTANCE.read(buf));
            case 178 -> new SdkException.Tax(FfiConverterString.INSTANCE.read(buf));
            case 179 -> new SdkException.Ua(FfiConverterString.INSTANCE.read(buf));
            case 180 -> new SdkException.Rpc(FfiConverterString.INSTANCE.read(buf));
            case 181 -> new SdkException.Qr(FfiConverterString.INSTANCE.read(buf));
            case 182 -> new SdkException.PayEnvelopeNoKey(FfiConverterString.INSTANCE.read(buf));
            default -> throw new java.lang.RuntimeException("invalid error enum value, something is very wrong!!");
        };
    }

    @Override
    public long allocationSize(SdkException value) {
        return 4L;
    }

    @Override
    public void write(SdkException value, java.nio.ByteBuffer buf) {
        switch(value) {
            case SdkException.Argument x -> {
                buf.putInt(1);
            }
            case SdkException.VaultVersion x -> {
                buf.putInt(2);
            }
            case SdkException.VaultFormat x -> {
                buf.putInt(3);
            }
            case SdkException.VaultIo x -> {
                buf.putInt(4);
            }
            case SdkException.StoreConflict x -> {
                buf.putInt(5);
            }
            case SdkException.KeystoreMismatch x -> {
                buf.putInt(6);
            }
            case SdkException.KeystoreRollback x -> {
                buf.putInt(7);
            }
            case SdkException.AccountUnverified x -> {
                buf.putInt(8);
            }
            case SdkException.SeedUnknown x -> {
                buf.putInt(9);
            }
            case SdkException.SeedExists x -> {
                buf.putInt(10);
            }
            case SdkException.LabelTaken x -> {
                buf.putInt(11);
            }
            case SdkException.ConfirmationMissing x -> {
                buf.putInt(12);
            }
            case SdkException.MnemonicInvalid x -> {
                buf.putInt(13);
            }
            case SdkException.VaultPassphraseWeak x -> {
                buf.putInt(14);
            }
            case SdkException.DerivationPassphraseShort x -> {
                buf.putInt(15);
            }
            case SdkException.OriginSignature x -> {
                buf.putInt(16);
            }
            case SdkException.AuthenticatorRefused x -> {
                buf.putInt(17);
            }
            case SdkException.ChainUnknown x -> {
                buf.putInt(18);
            }
            case SdkException.ChainProfileMismatch x -> {
                buf.putInt(19);
            }
            case SdkException.FeatureMissing x -> {
                buf.putInt(20);
            }
            case SdkException.PreparedStale x -> {
                buf.putInt(21);
            }
            case SdkException.PreparedUnknown x -> {
                buf.putInt(22);
            }
            case SdkException.OpaqueCallRefused x -> {
                buf.putInt(23);
            }
            case SdkException.FeeAboveCap x -> {
                buf.putInt(24);
            }
            case SdkException.GasAboveTxCap x -> {
                buf.putInt(25);
            }
            case SdkException.PayerDelegated x -> {
                buf.putInt(26);
            }
            case SdkException.SubmitPathNone x -> {
                buf.putInt(27);
            }
            case SdkException.VerdictRefused x -> {
                buf.putInt(28);
            }
            case SdkException.TxTypeRefused x -> {
                buf.putInt(29);
            }
            case SdkException.KindDisabled x -> {
                buf.putInt(30);
            }
            case SdkException.RawDigestRefused x -> {
                buf.putInt(31);
            }
            case SdkException.AppDomainRefused x -> {
                buf.putInt(32);
            }
            case SdkException.AppPurposeRefused x -> {
                buf.putInt(33);
            }
            case SdkException.AppSaltMismatch x -> {
                buf.putInt(34);
            }
            case SdkException.AppHandleForeign x -> {
                buf.putInt(35);
            }
            case SdkException.AppLabelRefused x -> {
                buf.putInt(36);
            }
            case SdkException.AppKeyUsage x -> {
                buf.putInt(37);
            }
            case SdkException.AppArenaFull x -> {
                buf.putInt(38);
            }
            case SdkException.KemKeyGone x -> {
                buf.putInt(39);
            }
            case SdkException.ReceiverUnregistered x -> {
                buf.putInt(40);
            }
            case SdkException.RegistrationUaMismatch x -> {
                buf.putInt(41);
            }
            case SdkException.RegistrationKindDisabled x -> {
                buf.putInt(42);
            }
            case SdkException.RegistrationPopInvalid x -> {
                buf.putInt(43);
            }
            case SdkException.RegistrationKemMissing x -> {
                buf.putInt(44);
            }
            case SdkException.AbiMismatch x -> {
                buf.putInt(45);
            }
            case SdkException.Internal x -> {
                buf.putInt(46);
            }
            case SdkException.AccountExists x -> {
                buf.putInt(47);
            }
            case SdkException.GasUnquoted x -> {
                buf.putInt(48);
            }
            case SdkException.ValidUntilRefused x -> {
                buf.putInt(49);
            }
            case SdkException.TokenUncatalogued x -> {
                buf.putInt(50);
            }
            case SdkException.LegKeyMismatch x -> {
                buf.putInt(51);
            }
            case SdkException.SignerNotAccountKey x -> {
                buf.putInt(52);
            }
            case SdkException.PqzOpeningUnsupported x -> {
                buf.putInt(53);
            }
            case SdkException.MsigSlotInactive x -> {
                buf.putInt(54);
            }
            case SdkException.GasSigBytesMissing x -> {
                buf.putInt(55);
            }
            case SdkException.SignedGasAboveCap x -> {
                buf.putInt(56);
            }
            case SdkException.GasItemUnpaired x -> {
                buf.putInt(57);
            }
            case SdkException.GasItemUnknown x -> {
                buf.putInt(58);
            }
            case SdkException.GasCountUnknown x -> {
                buf.putInt(59);
            }
            case SdkException.BlsMultiBelowThreshold x -> {
                buf.putInt(60);
            }
            case SdkException.GasFieldUnknown x -> {
                buf.putInt(61);
            }
            case SdkException.RegistrationVerifyOnly x -> {
                buf.putInt(62);
            }
            case SdkException.UaUnregistered x -> {
                buf.putInt(63);
            }
            case SdkException.PqzHomeNone x -> {
                buf.putInt(64);
            }
            case SdkException.DexNotListed x -> {
                buf.putInt(65);
            }
            case SdkException.PqzAuditorNative x -> {
                buf.putInt(66);
            }
            case SdkException.GasAboveBlockShare x -> {
                buf.putInt(67);
            }
            case SdkException.ImportKindRefused x -> {
                buf.putInt(68);
            }
            case SdkException.ImportNotPayee x -> {
                buf.putInt(69);
            }
            case SdkException.ImportRelayerBound x -> {
                buf.putInt(70);
            }
            case SdkException.ImportFeeRefused x -> {
                buf.putInt(71);
            }
            case SdkException.ImportExpired x -> {
                buf.putInt(72);
            }
            case SdkException.ImportConsumed x -> {
                buf.putInt(73);
            }
            case SdkException.ImportedOpRefused x -> {
                buf.putInt(74);
            }
            case SdkException.PayerUnavailable x -> {
                buf.putInt(75);
            }
            case SdkException.PaymentRequired x -> {
                buf.putInt(76);
            }
            case SdkException.UploadRejected x -> {
                buf.putInt(77);
            }
            case SdkException.UploadUnsettled x -> {
                buf.putInt(78);
            }
            case SdkException.ArweaveItem x -> {
                buf.putInt(79);
            }
            case SdkException.FileTooLarge x -> {
                buf.putInt(80);
            }
            case SdkException.FileHashMismatch x -> {
                buf.putInt(81);
            }
            case SdkException.Cancelled x -> {
                buf.putInt(82);
            }
            case SdkException.ProfileInUse x -> {
                buf.putInt(83);
            }
            case SdkException.ProfileOpen x -> {
                buf.putInt(84);
            }
            case SdkException.ProfileUnknown x -> {
                buf.putInt(85);
            }
            case SdkException.ProfileNameTaken x -> {
                buf.putInt(86);
            }
            case SdkException.ProfileNameInvalid x -> {
                buf.putInt(87);
            }
            case SdkException.ProfileLimit x -> {
                buf.putInt(88);
            }
            case SdkException.ProfileHiddenLimit x -> {
                buf.putInt(89);
            }
            case SdkException.ProfilePartFull x -> {
                buf.putInt(90);
            }
            case SdkException.ProfileRootUnsafe x -> {
                buf.putInt(91);
            }
            case SdkException.ProfilePassphraseRequired x -> {
                buf.putInt(92);
            }
            case SdkException.ProfilePassphraseWeak x -> {
                buf.putInt(93);
            }
            case SdkException.ProfileFormat x -> {
                buf.putInt(94);
            }
            case SdkException.ProfileVersion x -> {
                buf.putInt(95);
            }
            case SdkException.ProfileKdfTooLarge x -> {
                buf.putInt(96);
            }
            case SdkException.ProfileKdfOutOfMemory x -> {
                buf.putInt(97);
            }
            case SdkException.ProfileSearchTooLarge x -> {
                buf.putInt(98);
            }
            case SdkException.ProfileImportOpen x -> {
                buf.putInt(99);
            }
            case SdkException.ProfileExportTooLarge x -> {
                buf.putInt(100);
            }
            case SdkException.ProfileLocked x -> {
                buf.putInt(101);
            }
            case SdkException.ProfileBusy x -> {
                buf.putInt(102);
            }
            case SdkException.KeyLocked x -> {
                buf.putInt(103);
            }
            case SdkException.ProfileRollback x -> {
                buf.putInt(104);
            }
            case SdkException.ProfileDamaged x -> {
                buf.putInt(105);
            }
            case SdkException.ProfileHiddenAmbiguous x -> {
                buf.putInt(106);
            }
            case SdkException.CredentialMissing x -> {
                buf.putInt(107);
            }
            case SdkException.CredentialFileReadable x -> {
                buf.putInt(108);
            }
            case SdkException.UnderlyingFeeOnTop x -> {
                buf.putInt(109);
            }
            case SdkException.PublicWrapsUnfinished x -> {
                buf.putInt(110);
            }
            case SdkException.LaneCommitted x -> {
                buf.putInt(111);
            }
            case SdkException.QrMalformed x -> {
                buf.putInt(112);
            }
            case SdkException.QrSignatureInvalid x -> {
                buf.putInt(113);
            }
            case SdkException.QrExpired x -> {
                buf.putInt(114);
            }
            case SdkException.QrPayerMismatch x -> {
                buf.putInt(115);
            }
            case SdkException.QrTokenNotAllowed x -> {
                buf.putInt(116);
            }
            case SdkException.QrFieldUnknown x -> {
                buf.putInt(117);
            }
            case SdkException.QrAmountNotAllowed x -> {
                buf.putInt(118);
            }
            case SdkException.QrAmountNotScaled x -> {
                buf.putInt(119);
            }
            case SdkException.InvoiceUnsigned x -> {
                buf.putInt(120);
            }
            case SdkException.TaxReadUnconfirmed x -> {
                buf.putInt(121);
            }
            case SdkException.PoolSpendEventUnknown x -> {
                buf.putInt(122);
            }
            case SdkException.AnonDepositUnavailable x -> {
                buf.putInt(123);
            }
            case SdkException.AnonPayeeDepositUnfit x -> {
                buf.putInt(124);
            }
            case SdkException.AnonBlockTooSmall x -> {
                buf.putInt(125);
            }
            case SdkException.AnonContinuationUnfit x -> {
                buf.putInt(126);
            }
            case SdkException.AnonExitUnfit x -> {
                buf.putInt(127);
            }
            case SdkException.NoFittingPath x -> {
                buf.putInt(128);
            }
            case SdkException.RecipientUnverified x -> {
                buf.putInt(129);
            }
            case SdkException.ProofNotValid x -> {
                buf.putInt(130);
            }
            case SdkException.HandoffMismatch x -> {
                buf.putInt(131);
            }
            case SdkException.AuditorNotListed x -> {
                buf.putInt(132);
            }
            case SdkException.AuditorNotAssigned x -> {
                buf.putInt(133);
            }
            case SdkException.PaymentLanded x -> {
                buf.putInt(134);
            }
            case SdkException.KemKeyNotOwn x -> {
                buf.putInt(135);
            }
            case SdkException.KemVersionDedicated x -> {
                buf.putInt(136);
            }
            case SdkException.KemDedicationsUnconfirmed x -> {
                buf.putInt(137);
            }
            case SdkException.AnonRequestForeign x -> {
                buf.putInt(138);
            }
            case SdkException.AnonRequestNone x -> {
                buf.putInt(139);
            }
            case SdkException.AnonRequestUnverified x -> {
                buf.putInt(140);
            }
            case SdkException.KemHashMismatch x -> {
                buf.putInt(141);
            }
            case SdkException.AspListRefused x -> {
                buf.putInt(142);
            }
            case SdkException.OpeningRefused x -> {
                buf.putInt(143);
            }
            case SdkException.CustodyAttestationRefused x -> {
                buf.putInt(144);
            }
            case SdkException.AnonTierRefused x -> {
                buf.putInt(145);
            }
            case SdkException.RegistryReleaseUnsupported x -> {
                buf.putInt(146);
            }
            case SdkException.ViewKeyCheckUnconfirmed x -> {
                buf.putInt(147);
            }
            case SdkException.AnonRecipientKeyMismatch x -> {
                buf.putInt(148);
            }
            case SdkException.NoFreeRelayer x -> {
                buf.putInt(149);
            }
            case SdkException.TaxRefusalStands x -> {
                buf.putInt(150);
            }
            case SdkException.RollOverNeeded x -> {
                buf.putInt(151);
            }
            case SdkException.PoolReleaseUnsupported x -> {
                buf.putInt(152);
            }
            case SdkException.PoolIndexRefused x -> {
                buf.putInt(153);
            }
            case SdkException.PaymentNonceSpent x -> {
                buf.putInt(154);
            }
            case SdkException.StateFull x -> {
                buf.putInt(155);
            }
            case SdkException.PayoutBundleNotCurrent x -> {
                buf.putInt(156);
            }
            case SdkException.PayoutBundleRequired x -> {
                buf.putInt(157);
            }
            case SdkException.PayoutBundleMismatch x -> {
                buf.putInt(158);
            }
            case SdkException.SignerPathUnconfigured x -> {
                buf.putInt(159);
            }
            case SdkException.AuditExportVersion x -> {
                buf.putInt(160);
            }
            case SdkException.MsigDexFormRefused x -> {
                buf.putInt(161);
            }
            case SdkException.ReceiverKindNotAccepted x -> {
                buf.putInt(162);
            }
            case SdkException.TokenKeyExposureNotAccepted x -> {
                buf.putInt(163);
            }
            case SdkException.RequestAuthDue x -> {
                buf.putInt(164);
            }
            case SdkException.RequestAuthRefused x -> {
                buf.putInt(165);
            }
            case SdkException.QrDigestMismatch x -> {
                buf.putInt(166);
            }
            case SdkException.SecondAuditorRequired x -> {
                buf.putInt(167);
            }
            case SdkException.SecondAuditorFormUnsupported x -> {
                buf.putInt(168);
            }
            case SdkException.TxExceedsChainLimit x -> {
                buf.putInt(169);
            }
            case SdkException.PayIdPaid x -> {
                buf.putInt(170);
            }
            case SdkException.RegistrationPqzKeyInUse x -> {
                buf.putInt(171);
            }
            case SdkException.SecondAuditorKeyMissing x -> {
                buf.putInt(172);
            }
            case SdkException.SecondAuditorAsParty x -> {
                buf.putInt(173);
            }
            case SdkException.HiddenFeeUnfit x -> {
                buf.putInt(174);
            }
            case SdkException.SecondAuditorPayeesOverCap x -> {
                buf.putInt(175);
            }
            case SdkException.OpUnsupported x -> {
                buf.putInt(176);
            }
            case SdkException.QuoteRaised x -> {
                buf.putInt(177);
            }
            case SdkException.Tax x -> {
                buf.putInt(178);
            }
            case SdkException.Ua x -> {
                buf.putInt(179);
            }
            case SdkException.Rpc x -> {
                buf.putInt(180);
            }
            case SdkException.Qr x -> {
                buf.putInt(181);
            }
            case SdkException.PayEnvelopeNoKey x -> {
                buf.putInt(182);
            }
            default -> throw new java.lang.RuntimeException("invalid error enum value, something is very wrong!!");
        };
    }
}



