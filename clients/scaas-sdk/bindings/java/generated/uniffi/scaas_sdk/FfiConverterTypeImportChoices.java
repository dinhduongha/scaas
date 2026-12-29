package uniffi.scaas_sdk;


public enum FfiConverterTypeImportChoices implements FfiConverterRustBuffer<ImportChoices> {
  INSTANCE;

  @Override
  public ImportChoices read(java.nio.ByteBuffer buf) {
    return new ImportChoices(
      FfiConverterInt32Array.INSTANCE.read(buf),
      FfiConverterOptionalTypeKdfParams.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ImportChoices value) {
      return (
            FfiConverterInt32Array.INSTANCE.allocationSize(value.confirm()) +
            FfiConverterOptionalTypeKdfParams.INSTANCE.allocationSize(value.kdf())
      );
  }

  @Override
  public void write(ImportChoices value, java.nio.ByteBuffer buf) {
      FfiConverterInt32Array.INSTANCE.write(value.confirm(), buf);
      FfiConverterOptionalTypeKdfParams.INSTANCE.write(value.kdf(), buf);
  }
}



