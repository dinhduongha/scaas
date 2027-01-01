package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonDepositPublic implements FfiConverterRustBuffer<ZetherAnonDepositPublic> {
  INSTANCE;

  @Override
  public ZetherAnonDepositPublic read(java.nio.ByteBuffer buf) {
    return new ZetherAnonDepositPublic(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeKeyRef.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalTypeAnonPayee.INSTANCE.read(buf),
      FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterOptionalTypeZetherAnonGroupDeposit.INSTANCE.read(buf),
      FfiConverterOptionalTypeZetherAnonCustodyAttestation.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonDepositPublic value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.seed()) +
            FfiConverterTypeKeyRef.INSTANCE.allocationSize(value.key()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterString.INSTANCE.allocationSize(value.denomination()) +
            FfiConverterOptionalTypeAnonPayee.INSTANCE.allocationSize(value.payee()) +
            FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.allocationSize(value.confirmed()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validUntilBlock()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.dummy()) +
            FfiConverterOptionalTypeZetherAnonGroupDeposit.INSTANCE.allocationSize(value.group()) +
            FfiConverterOptionalTypeZetherAnonCustodyAttestation.INSTANCE.allocationSize(value.attestation()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.secondAuditor())
      );
  }

  @Override
  public void write(ZetherAnonDepositPublic value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.seed(), buf);
      FfiConverterTypeKeyRef.INSTANCE.write(value.key(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterString.INSTANCE.write(value.denomination(), buf);
      FfiConverterOptionalTypeAnonPayee.INSTANCE.write(value.payee(), buf);
      FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.write(value.confirmed(), buf);
      FfiConverterLong.INSTANCE.write(value.validUntilBlock(), buf);
      FfiConverterBoolean.INSTANCE.write(value.dummy(), buf);
      FfiConverterOptionalTypeZetherAnonGroupDeposit.INSTANCE.write(value.group(), buf);
      FfiConverterOptionalTypeZetherAnonCustodyAttestation.INSTANCE.write(value.attestation(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.secondAuditor(), buf);
  }
}



