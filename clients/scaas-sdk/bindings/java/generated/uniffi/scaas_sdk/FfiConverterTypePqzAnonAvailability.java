package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonAvailability implements FfiConverterRustBuffer<PqzAnonAvailability> {
  INSTANCE;

  @Override
  public PqzAnonAvailability read(java.nio.ByteBuffer buf) {
    return new PqzAnonAvailability(
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalShort.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonAvailability value) {
      return (
            FfiConverterBoolean.INSTANCE.allocationSize(value.available()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.entry()) +
            FfiConverterOptionalShort.INSTANCE.allocationSize(value.quorum()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.unreached())
      );
  }

  @Override
  public void write(PqzAnonAvailability value, java.nio.ByteBuffer buf) {
      FfiConverterBoolean.INSTANCE.write(value.available(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.entry(), buf);
      FfiConverterOptionalShort.INSTANCE.write(value.quorum(), buf);
      FfiConverterBoolean.INSTANCE.write(value.unreached(), buf);
  }
}



