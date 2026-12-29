package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherTaxMatch implements FfiConverterRustBuffer<ZetherTaxMatch> {
  INSTANCE;

  @Override
  public ZetherTaxMatch read(java.nio.ByteBuffer buf) {
    return new ZetherTaxMatch(
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherTaxMatch value) {
      return (
            FfiConverterBoolean.INSTANCE.allocationSize(value.net()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value._class()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.tax()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.reference()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.paid())
      );
  }

  @Override
  public void write(ZetherTaxMatch value, java.nio.ByteBuffer buf) {
      FfiConverterBoolean.INSTANCE.write(value.net(), buf);
      FfiConverterBoolean.INSTANCE.write(value._class(), buf);
      FfiConverterBoolean.INSTANCE.write(value.tax(), buf);
      FfiConverterBoolean.INSTANCE.write(value.reference(), buf);
      FfiConverterBoolean.INSTANCE.write(value.paid(), buf);
  }
}



