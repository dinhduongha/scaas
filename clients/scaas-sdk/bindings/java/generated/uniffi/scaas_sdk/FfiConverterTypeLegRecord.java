package uniffi.scaas_sdk;


public enum FfiConverterTypeLegRecord implements FfiConverterRustBuffer<LegRecord> {
  INSTANCE;

  @Override
  public LegRecord read(java.nio.ByteBuffer buf) {
    return new LegRecord(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(LegRecord value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.num()) +
            FfiConverterString.INSTANCE.allocationSize(value.den()) +
            FfiConverterString.INSTANCE.allocationSize(value.reserve()) +
            FfiConverterByte.INSTANCE.allocationSize(value.decimals()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.wrapEnabled()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.disableReason())
      );
  }

  @Override
  public void write(LegRecord value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.num(), buf);
      FfiConverterString.INSTANCE.write(value.den(), buf);
      FfiConverterString.INSTANCE.write(value.reserve(), buf);
      FfiConverterByte.INSTANCE.write(value.decimals(), buf);
      FfiConverterBoolean.INSTANCE.write(value.wrapEnabled(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.disableReason(), buf);
  }
}



