package uniffi.scaas_sdk;


public enum FfiConverterTypePqzStoreConfig implements FfiConverterRustBuffer<PqzStoreConfig> {
  INSTANCE;

  @Override
  public PqzStoreConfig read(java.nio.ByteBuffer buf) {
    return new PqzStoreConfig(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzStoreConfig value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.name()) +
            FfiConverterString.INSTANCE.allocationSize(value.adapter()) +
            FfiConverterString.INSTANCE.allocationSize(value.place())
      );
  }

  @Override
  public void write(PqzStoreConfig value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.name(), buf);
      FfiConverterString.INSTANCE.write(value.adapter(), buf);
      FfiConverterString.INSTANCE.write(value.place(), buf);
  }
}



