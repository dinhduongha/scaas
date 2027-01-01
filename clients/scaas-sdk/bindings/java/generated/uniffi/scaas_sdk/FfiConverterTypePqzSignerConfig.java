package uniffi.scaas_sdk;


public enum FfiConverterTypePqzSignerConfig implements FfiConverterRustBuffer<PqzSignerConfig> {
  INSTANCE;

  @Override
  public PqzSignerConfig read(java.nio.ByteBuffer buf) {
    return new PqzSignerConfig(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterSequenceTypeEndpointConfig.INSTANCE.read(buf),
      FfiConverterSequenceTypePqzStoreConfig.INSTANCE.read(buf),
      FfiConverterOptionalInteger.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzSignerConfig value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.ua()) +
            FfiConverterSequenceTypeEndpointConfig.INSTANCE.allocationSize(value.endpoints()) +
            FfiConverterSequenceTypePqzStoreConfig.INSTANCE.allocationSize(value.stores()) +
            FfiConverterOptionalInteger.INSTANCE.allocationSize(value.sigMax()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.requestMaxSecs()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.validMaxSecs())
      );
  }

  @Override
  public void write(PqzSignerConfig value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.ua(), buf);
      FfiConverterSequenceTypeEndpointConfig.INSTANCE.write(value.endpoints(), buf);
      FfiConverterSequenceTypePqzStoreConfig.INSTANCE.write(value.stores(), buf);
      FfiConverterOptionalInteger.INSTANCE.write(value.sigMax(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.requestMaxSecs(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.validMaxSecs(), buf);
  }
}



