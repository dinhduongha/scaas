package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeSubmitQuote implements FfiConverterRustBuffer<SubmitQuote> {
  INSTANCE;

  @Override
  public SubmitQuote read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeSubmitQuote.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(SubmitQuote value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeSubmitQuote.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(SubmitQuote value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeSubmitQuote.INSTANCE.write(value, buf);
    }
  }
}



