package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeConfirmDeleteUnbacked implements FfiConverterRustBuffer<ConfirmDeleteUnbacked> {
  INSTANCE;

  @Override
  public ConfirmDeleteUnbacked read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeConfirmDeleteUnbacked.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(ConfirmDeleteUnbacked value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeConfirmDeleteUnbacked.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(ConfirmDeleteUnbacked value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeConfirmDeleteUnbacked.INSTANCE.write(value, buf);
    }
  }
}

