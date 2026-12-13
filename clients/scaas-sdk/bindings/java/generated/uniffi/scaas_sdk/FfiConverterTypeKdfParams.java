package uniffi.scaas_sdk;


public enum FfiConverterTypeKdfParams implements FfiConverterRustBuffer<KdfParams> {
  INSTANCE;

  @Override
  public KdfParams read(java.nio.ByteBuffer buf) {
    return new KdfParams(
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(KdfParams value) {
      return (
            FfiConverterInteger.INSTANCE.allocationSize(value.mKib()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.t())
      );
  }

  @Override
  public void write(KdfParams value, java.nio.ByteBuffer buf) {
      FfiConverterInteger.INSTANCE.write(value.mKib(), buf);
      FfiConverterInteger.INSTANCE.write(value.t(), buf);
  }
}



