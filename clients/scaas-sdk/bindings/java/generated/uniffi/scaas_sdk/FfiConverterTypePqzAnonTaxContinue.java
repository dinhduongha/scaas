package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonTaxContinue implements FfiConverterRustBuffer<PqzAnonTaxContinue> {
  INSTANCE;

  @Override
  public PqzAnonTaxContinue read(java.nio.ByteBuffer buf) {
    return new PqzAnonTaxContinue(
      FfiConverterTypePqzAnonScanRequest.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalTypePqzAnonOwedBy.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterOptionalTypePqzAnonTaxTerms.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonTaxContinue value) {
      return (
            FfiConverterTypePqzAnonScanRequest.INSTANCE.allocationSize(value.scan()) +
            FfiConverterString.INSTANCE.allocationSize(value.nullifier()) +
            FfiConverterString.INSTANCE.allocationSize(value.payment()) +
            FfiConverterString.INSTANCE.allocationSize(value.payee()) +
            FfiConverterOptionalTypePqzAnonOwedBy.INSTANCE.allocationSize(value.by()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validBlocks()) +
            FfiConverterOptionalTypePqzAnonTaxTerms.INSTANCE.allocationSize(value.terms()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.untaxed()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.readWith()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.readAgreed())
      );
  }

  @Override
  public void write(PqzAnonTaxContinue value, java.nio.ByteBuffer buf) {
      FfiConverterTypePqzAnonScanRequest.INSTANCE.write(value.scan(), buf);
      FfiConverterString.INSTANCE.write(value.nullifier(), buf);
      FfiConverterString.INSTANCE.write(value.payment(), buf);
      FfiConverterString.INSTANCE.write(value.payee(), buf);
      FfiConverterOptionalTypePqzAnonOwedBy.INSTANCE.write(value.by(), buf);
      FfiConverterLong.INSTANCE.write(value.validBlocks(), buf);
      FfiConverterOptionalTypePqzAnonTaxTerms.INSTANCE.write(value.terms(), buf);
      FfiConverterBoolean.INSTANCE.write(value.untaxed(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.readWith(), buf);
      FfiConverterBoolean.INSTANCE.write(value.readAgreed(), buf);
  }
}



