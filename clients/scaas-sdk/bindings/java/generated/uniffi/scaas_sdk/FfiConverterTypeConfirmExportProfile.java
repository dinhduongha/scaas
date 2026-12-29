package uniffi.scaas_sdk;


public enum FfiConverterTypeConfirmExportProfile implements FfiConverterRustBuffer<ConfirmExportProfile> {
  INSTANCE;

  @Override
  public ConfirmExportProfile read(java.nio.ByteBuffer buf) {
    return new ConfirmExportProfile(
      FfiConverterTypeSecretBytes.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ConfirmExportProfile value) {
      return (
            FfiConverterTypeSecretBytes.INSTANCE.allocationSize(value.name())
      );
  }

  @Override
  public void write(ConfirmExportProfile value, java.nio.ByteBuffer buf) {
      FfiConverterTypeSecretBytes.INSTANCE.write(value.name(), buf);
  }
}



