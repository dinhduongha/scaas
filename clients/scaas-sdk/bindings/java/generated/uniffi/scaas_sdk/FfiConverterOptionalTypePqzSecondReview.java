package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypePqzSecondReview implements FfiConverterRustBuffer<PqzSecondReview> {
  INSTANCE;

  @Override
  public PqzSecondReview read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypePqzSecondReview.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(PqzSecondReview value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypePqzSecondReview.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(PqzSecondReview value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypePqzSecondReview.INSTANCE.write(value, buf);
    }
  }
}



