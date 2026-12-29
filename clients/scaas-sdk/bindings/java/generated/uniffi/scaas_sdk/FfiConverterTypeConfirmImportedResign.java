package uniffi.scaas_sdk;


public enum FfiConverterTypeConfirmImportedResign implements FfiConverterRustBuffer<ConfirmImportedResign> {
  INSTANCE;

  @Override
  public ConfirmImportedResign read(java.nio.ByteBuffer buf) {
    return new ConfirmImportedResign(
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ConfirmImportedResign value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.contract())
      );
  }

  @Override
  public void write(ConfirmImportedResign value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.contract(), buf);
  }
}



