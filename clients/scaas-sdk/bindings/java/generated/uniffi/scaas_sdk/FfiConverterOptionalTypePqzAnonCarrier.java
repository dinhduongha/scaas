package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypePqzAnonCarrier implements FfiConverterRustBuffer<PqzAnonCarrier> {
  INSTANCE;

  @Override
  public PqzAnonCarrier read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypePqzAnonCarrier.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(PqzAnonCarrier value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypePqzAnonCarrier.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(PqzAnonCarrier value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypePqzAnonCarrier.INSTANCE.write(value, buf);
    }
  }
}



