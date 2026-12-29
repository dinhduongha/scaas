package uniffi.scaas_sdk;


public enum FfiConverterTypeTaxClassView implements FfiConverterRustBuffer<TaxClassView> {
  INSTANCE;

  @Override
  public TaxClassView read(java.nio.ByteBuffer buf) {
    return new TaxClassView(
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterOptionalByte.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(TaxClassView value) {
      return (
            FfiConverterByte.INSTANCE.allocationSize(value.id()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.retired()) +
            FfiConverterOptionalByte.INSTANCE.allocationSize(value.mode()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.rateMinPpm()) +
            FfiConverterLong.INSTANCE.allocationSize(value.floor()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.rateMaxPpm()) +
            FfiConverterLong.INSTANCE.allocationSize(value.cap())
      );
  }

  @Override
  public void write(TaxClassView value, java.nio.ByteBuffer buf) {
      FfiConverterByte.INSTANCE.write(value.id(), buf);
      FfiConverterBoolean.INSTANCE.write(value.retired(), buf);
      FfiConverterOptionalByte.INSTANCE.write(value.mode(), buf);
      FfiConverterInteger.INSTANCE.write(value.rateMinPpm(), buf);
      FfiConverterLong.INSTANCE.write(value.floor(), buf);
      FfiConverterInteger.INSTANCE.write(value.rateMaxPpm(), buf);
      FfiConverterLong.INSTANCE.write(value.cap(), buf);
  }
}



