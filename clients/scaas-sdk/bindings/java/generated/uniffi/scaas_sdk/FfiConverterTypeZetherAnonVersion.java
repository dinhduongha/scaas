package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonVersion implements FfiConverterRustBuffer<ZetherAnonVersion> {
  INSTANCE;

  @Override
  public ZetherAnonVersion read(java.nio.ByteBuffer buf) {
    return new ZetherAnonVersion(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonVersionUse.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonVersion value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.version()) +
            FfiConverterTypeZetherAnonVersionUse.INSTANCE.allocationSize(value.used())
      );
  }

  @Override
  public void write(ZetherAnonVersion value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.version(), buf);
      FfiConverterTypeZetherAnonVersionUse.INSTANCE.write(value.used(), buf);
  }
}



