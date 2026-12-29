package uniffi.scaas_sdk;


public enum FfiConverterTypeUaSetConfTaxClass implements FfiConverterRustBuffer<UaSetConfTaxClass> {
  INSTANCE;

  @Override
  public UaSetConfTaxClass read(java.nio.ByteBuffer buf) {
    return new UaSetConfTaxClass(
      FfiConverterTypeKeyRef.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterTypeEnvelope.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(UaSetConfTaxClass value) {
      return (
            FfiConverterTypeKeyRef.INSTANCE.allocationSize(value.signer()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.batch()) +
            FfiConverterString.INSTANCE.allocationSize(value.target()) +
            FfiConverterString.INSTANCE.allocationSize(value.taxClass()) +
            FfiConverterString.INSTANCE.allocationSize(value.taxMode()) +
            FfiConverterString.INSTANCE.allocationSize(value.rateMinPpm()) +
            FfiConverterString.INSTANCE.allocationSize(value.rateMaxPpm()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.capped()) +
            FfiConverterString.INSTANCE.allocationSize(value.floor()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.chainUid()) +
            FfiConverterTypeEnvelope.INSTANCE.allocationSize(value.envelope())
      );
  }

  @Override
  public void write(UaSetConfTaxClass value, java.nio.ByteBuffer buf) {
      FfiConverterTypeKeyRef.INSTANCE.write(value.signer(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.batch(), buf);
      FfiConverterString.INSTANCE.write(value.target(), buf);
      FfiConverterString.INSTANCE.write(value.taxClass(), buf);
      FfiConverterString.INSTANCE.write(value.taxMode(), buf);
      FfiConverterString.INSTANCE.write(value.rateMinPpm(), buf);
      FfiConverterString.INSTANCE.write(value.rateMaxPpm(), buf);
      FfiConverterBoolean.INSTANCE.write(value.capped(), buf);
      FfiConverterString.INSTANCE.write(value.floor(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.chainUid(), buf);
      FfiConverterTypeEnvelope.INSTANCE.write(value.envelope(), buf);
  }
}



