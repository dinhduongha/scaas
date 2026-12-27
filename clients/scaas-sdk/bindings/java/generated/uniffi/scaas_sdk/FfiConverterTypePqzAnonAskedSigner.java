package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonAskedSigner implements FfiConverterRustBuffer<PqzAnonAskedSigner> {
  INSTANCE;

  @Override
  public PqzAnonAskedSigner read(java.nio.ByteBuffer buf) {
    return new PqzAnonAskedSigner(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonAskedSigner value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.ua()) +
            FfiConverterLong.INSTANCE.allocationSize(value.requestMaxSecs()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validMaxSecs())
      );
  }

  @Override
  public void write(PqzAnonAskedSigner value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.ua(), buf);
      FfiConverterLong.INSTANCE.write(value.requestMaxSecs(), buf);
      FfiConverterLong.INSTANCE.write(value.validMaxSecs(), buf);
  }
}



