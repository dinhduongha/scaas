package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonAspLists implements FfiConverterRustBuffer<PqzAnonAspLists> {
  INSTANCE;

  @Override
  public PqzAnonAspLists read(java.nio.ByteBuffer buf) {
    return new PqzAnonAspLists(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonAspLists value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.limit()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.lists())
      );
  }

  @Override
  public void write(PqzAnonAspLists value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.limit(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.lists(), buf);
  }
}



