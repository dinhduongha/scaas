package uniffi.scaas_sdk;


public enum FfiConverterTypeConfirmDeleteProfile implements FfiConverterRustBuffer<ConfirmDeleteProfile> {
  INSTANCE;

  @Override
  public ConfirmDeleteProfile read(java.nio.ByteBuffer buf) {
    return new ConfirmDeleteProfile(
      FfiConverterTypeSecretBytes.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ConfirmDeleteProfile value) {
      return (
            FfiConverterTypeSecretBytes.INSTANCE.allocationSize(value.name())
      );
  }

  @Override
  public void write(ConfirmDeleteProfile value, java.nio.ByteBuffer buf) {
      FfiConverterTypeSecretBytes.INSTANCE.write(value.name(), buf);
  }
}



