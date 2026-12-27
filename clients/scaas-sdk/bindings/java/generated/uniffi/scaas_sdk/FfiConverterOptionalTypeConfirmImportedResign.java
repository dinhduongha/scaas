package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeConfirmImportedResign implements FfiConverterRustBuffer<ConfirmImportedResign> {
  INSTANCE;

  @Override
  public ConfirmImportedResign read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeConfirmImportedResign.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(ConfirmImportedResign value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeConfirmImportedResign.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(ConfirmImportedResign value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeConfirmImportedResign.INSTANCE.write(value, buf);
    }
  }
}



