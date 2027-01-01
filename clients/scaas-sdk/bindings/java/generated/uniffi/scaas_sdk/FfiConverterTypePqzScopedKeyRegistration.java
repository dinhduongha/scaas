package uniffi.scaas_sdk;


public enum FfiConverterTypePqzScopedKeyRegistration implements FfiConverterRustBuffer<PqzScopedKeyRegistration> {
  INSTANCE;

  @Override
  public PqzScopedKeyRegistration read(java.nio.ByteBuffer buf) {
    return new PqzScopedKeyRegistration(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeScopedKeyStage.INSTANCE.read(buf),
      FfiConverterOptionalTypeRegistryJob.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzScopedKeyRegistration value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.id()) +
            FfiConverterTypeScopedKeyStage.INSTANCE.allocationSize(value.stage()) +
            FfiConverterOptionalTypeRegistryJob.INSTANCE.allocationSize(value.job())
      );
  }

  @Override
  public void write(PqzScopedKeyRegistration value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.id(), buf);
      FfiConverterTypeScopedKeyStage.INSTANCE.write(value.stage(), buf);
      FfiConverterOptionalTypeRegistryJob.INSTANCE.write(value.job(), buf);
  }
}



