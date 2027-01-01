package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonDepositHidden implements FfiConverterRustBuffer<PqzAnonDepositHidden> {
  INSTANCE;

  @Override
  public PqzAnonDepositHidden read(java.nio.ByteBuffer buf) {
    return new PqzAnonDepositHidden(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeKeyRef.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalTypeAnonPayee.INSTANCE.read(buf),
      FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterTypeEnvelope.INSTANCE.read(buf),
      FfiConverterOptionalTypeAcceptPqzTokenKeyExposure.INSTANCE.read(buf),
      FfiConverterOptionalTypeKeyRef.INSTANCE.read(buf),
      FfiConverterOptionalTypePqzAnonOwnSteps.INSTANCE.read(buf),
      FfiConverterOptionalTypeConfirmPayerLink.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterOptionalTypePqzAnonGroupDepositHidden.INSTANCE.read(buf),
      FfiConverterOptionalTypePqzAnonCustodyAttestation.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonDepositHidden value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.seed()) +
            FfiConverterTypeKeyRef.INSTANCE.allocationSize(value.key()) +
            FfiConverterLong.INSTANCE.allocationSize(value.keyVersion()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterString.INSTANCE.allocationSize(value.amount()) +
            FfiConverterOptionalTypeAnonPayee.INSTANCE.allocationSize(value.payee()) +
            FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.allocationSize(value.confirmed()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.batch()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validUntilBlock()) +
            FfiConverterTypeEnvelope.INSTANCE.allocationSize(value.envelope()) +
            FfiConverterOptionalTypeAcceptPqzTokenKeyExposure.INSTANCE.allocationSize(value.acceptTokenKeyExposure()) +
            FfiConverterOptionalTypeKeyRef.INSTANCE.allocationSize(value.payer()) +
            FfiConverterOptionalTypePqzAnonOwnSteps.INSTANCE.allocationSize(value.ownSteps()) +
            FfiConverterOptionalTypeConfirmPayerLink.INSTANCE.allocationSize(value.ownLink()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.submitter()) +
            FfiConverterOptionalTypePqzAnonGroupDepositHidden.INSTANCE.allocationSize(value.group()) +
            FfiConverterOptionalTypePqzAnonCustodyAttestation.INSTANCE.allocationSize(value.attestation())
      );
  }

  @Override
  public void write(PqzAnonDepositHidden value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.seed(), buf);
      FfiConverterTypeKeyRef.INSTANCE.write(value.key(), buf);
      FfiConverterLong.INSTANCE.write(value.keyVersion(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterString.INSTANCE.write(value.amount(), buf);
      FfiConverterOptionalTypeAnonPayee.INSTANCE.write(value.payee(), buf);
      FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.write(value.confirmed(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.batch(), buf);
      FfiConverterLong.INSTANCE.write(value.validUntilBlock(), buf);
      FfiConverterTypeEnvelope.INSTANCE.write(value.envelope(), buf);
      FfiConverterOptionalTypeAcceptPqzTokenKeyExposure.INSTANCE.write(value.acceptTokenKeyExposure(), buf);
      FfiConverterOptionalTypeKeyRef.INSTANCE.write(value.payer(), buf);
      FfiConverterOptionalTypePqzAnonOwnSteps.INSTANCE.write(value.ownSteps(), buf);
      FfiConverterOptionalTypeConfirmPayerLink.INSTANCE.write(value.ownLink(), buf);
      FfiConverterBoolean.INSTANCE.write(value.submitter(), buf);
      FfiConverterOptionalTypePqzAnonGroupDepositHidden.INSTANCE.write(value.group(), buf);
      FfiConverterOptionalTypePqzAnonCustodyAttestation.INSTANCE.write(value.attestation(), buf);
  }
}



