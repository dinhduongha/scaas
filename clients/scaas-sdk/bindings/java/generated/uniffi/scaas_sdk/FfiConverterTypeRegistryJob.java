package uniffi.scaas_sdk;


public enum FfiConverterTypeRegistryJob implements FfiConverterRustBuffer<RegistryJob> {
  INSTANCE;

  @Override
  public RegistryJob read(java.nio.ByteBuffer buf) {
    return new RegistryJob(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(RegistryJob value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.entry()) +
            FfiConverterString.INSTANCE.allocationSize(value.contract()) +
            FfiConverterString.INSTANCE.allocationSize(value.args()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.validUntilBlock())
      );
  }

  @Override
  public void write(RegistryJob value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.entry(), buf);
      FfiConverterString.INSTANCE.write(value.contract(), buf);
      FfiConverterString.INSTANCE.write(value.args(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.validUntilBlock(), buf);
  }
}



