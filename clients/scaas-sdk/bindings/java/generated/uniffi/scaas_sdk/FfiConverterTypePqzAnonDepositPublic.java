package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonDepositPublic implements FfiConverterRustBuffer<PqzAnonDepositPublic> {
  INSTANCE;

  @Override
  public PqzAnonDepositPublic read(java.nio.ByteBuffer buf) {
    return new PqzAnonDepositPublic(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeKeyRef.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalTypeAnonPayee.INSTANCE.read(buf),
      FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterOptionalTypePqzAnonGroupDepositPublic.INSTANCE.read(buf),
      FfiConverterOptionalTypePqzAnonCustodyAttestation.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonDepositPublic value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.seed()) +
            FfiConverterTypeKeyRef.INSTANCE.allocationSize(value.key()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterString.INSTANCE.allocationSize(value.denomination()) +
            FfiConverterOptionalTypeAnonPayee.INSTANCE.allocationSize(value.payee()) +
            FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.allocationSize(value.confirmed()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.batch()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validUntilBlock()) +
            FfiConverterOptionalTypePqzAnonGroupDepositPublic.INSTANCE.allocationSize(value.group()) +
            FfiConverterOptionalTypePqzAnonCustodyAttestation.INSTANCE.allocationSize(value.attestation())
      );
  }

  @Override
  public void write(PqzAnonDepositPublic value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.seed(), buf);
      FfiConverterTypeKeyRef.INSTANCE.write(value.key(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterString.INSTANCE.write(value.denomination(), buf);
      FfiConverterOptionalTypeAnonPayee.INSTANCE.write(value.payee(), buf);
      FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.write(value.confirmed(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.batch(), buf);
      FfiConverterLong.INSTANCE.write(value.validUntilBlock(), buf);
      FfiConverterOptionalTypePqzAnonGroupDepositPublic.INSTANCE.write(value.group(), buf);
      FfiConverterOptionalTypePqzAnonCustodyAttestation.INSTANCE.write(value.attestation(), buf);
  }
}



