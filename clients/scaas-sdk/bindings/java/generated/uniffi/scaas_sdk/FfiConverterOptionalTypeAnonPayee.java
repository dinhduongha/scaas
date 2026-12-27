package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeAnonPayee implements FfiConverterRustBuffer<AnonPayee> {
  INSTANCE;

  @Override
  public AnonPayee read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeAnonPayee.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(AnonPayee value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeAnonPayee.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(AnonPayee value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeAnonPayee.INSTANCE.write(value, buf);
    }
  }
}



