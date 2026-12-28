package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherTaxCredits implements FfiConverterRustBuffer<ZetherTaxCredits> {
  INSTANCE;

  @Override
  public ZetherTaxCredits read(java.nio.ByteBuffer buf) {
    return new ZetherTaxCredits(
      FfiConverterSequenceTypeZetherTaxReceived.INSTANCE.read(buf),
      FfiConverterInt64Array.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherTaxCredits value) {
      return (
            FfiConverterSequenceTypeZetherTaxReceived.INSTANCE.allocationSize(value.credits()) +
            FfiConverterInt64Array.INSTANCE.allocationSize(value.refused()) +
            FfiConverterLong.INSTANCE.allocationSize(value.handled()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.complete()) +
            FfiConverterLong.INSTANCE.allocationSize(value.block()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.sources())
      );
  }

  @Override
  public void write(ZetherTaxCredits value, java.nio.ByteBuffer buf) {
      FfiConverterSequenceTypeZetherTaxReceived.INSTANCE.write(value.credits(), buf);
      FfiConverterInt64Array.INSTANCE.write(value.refused(), buf);
      FfiConverterLong.INSTANCE.write(value.handled(), buf);
      FfiConverterBoolean.INSTANCE.write(value.complete(), buf);
      FfiConverterLong.INSTANCE.write(value.block(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.sources(), buf);
  }
}



