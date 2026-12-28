package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonAspLists implements FfiConverterRustBuffer<ZetherAnonAspLists> {
  INSTANCE;

  @Override
  public ZetherAnonAspLists read(java.nio.ByteBuffer buf) {
    return new ZetherAnonAspLists(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonAspLists value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.limit()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.lists())
      );
  }

  @Override
  public void write(ZetherAnonAspLists value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.limit(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.lists(), buf);
  }
}



