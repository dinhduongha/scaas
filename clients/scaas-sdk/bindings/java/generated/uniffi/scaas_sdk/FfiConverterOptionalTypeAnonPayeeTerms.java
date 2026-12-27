package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeAnonPayeeTerms implements FfiConverterRustBuffer<AnonPayeeTerms> {
  INSTANCE;

  @Override
  public AnonPayeeTerms read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeAnonPayeeTerms.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(AnonPayeeTerms value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeAnonPayeeTerms.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(AnonPayeeTerms value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeAnonPayeeTerms.INSTANCE.write(value, buf);
    }
  }
}



