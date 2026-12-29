package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonReference implements FfiConverterRustBuffer<ZetherAnonReference> {
  INSTANCE;

  @Override
  public ZetherAnonReference read(java.nio.ByteBuffer buf) {
    return new ZetherAnonReference(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonReference value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.size()) +
            FfiConverterLong.INSTANCE.allocationSize(value.received()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.start()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.loaded())
      );
  }

  @Override
  public void write(ZetherAnonReference value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.size(), buf);
      FfiConverterLong.INSTANCE.write(value.received(), buf);
      FfiConverterInteger.INSTANCE.write(value.start(), buf);
      FfiConverterBoolean.INSTANCE.write(value.loaded(), buf);
  }
}



