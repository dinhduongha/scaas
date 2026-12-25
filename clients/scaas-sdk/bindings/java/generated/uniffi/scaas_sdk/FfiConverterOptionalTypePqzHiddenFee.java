package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypePqzHiddenFee implements FfiConverterRustBuffer<PqzHiddenFee> {
  INSTANCE;

  @Override
  public PqzHiddenFee read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypePqzHiddenFee.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(PqzHiddenFee value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypePqzHiddenFee.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(PqzHiddenFee value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypePqzHiddenFee.INSTANCE.write(value, buf);
    }
  }
}



