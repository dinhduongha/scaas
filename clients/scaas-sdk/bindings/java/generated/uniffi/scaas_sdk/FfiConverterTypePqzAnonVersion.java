package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonVersion implements FfiConverterRustBuffer<PqzAnonVersion> {
  INSTANCE;

  @Override
  public PqzAnonVersion read(java.nio.ByteBuffer buf) {
    return new PqzAnonVersion(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterTypePqzAnonVersionUse.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonVersion value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.version()) +
            FfiConverterTypePqzAnonVersionUse.INSTANCE.allocationSize(value.used()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.outside())
      );
  }

  @Override
  public void write(PqzAnonVersion value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.version(), buf);
      FfiConverterTypePqzAnonVersionUse.INSTANCE.write(value.used(), buf);
      FfiConverterBoolean.INSTANCE.write(value.outside(), buf);
  }
}



