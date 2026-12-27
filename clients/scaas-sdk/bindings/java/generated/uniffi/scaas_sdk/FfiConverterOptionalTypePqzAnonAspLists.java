package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypePqzAnonAspLists implements FfiConverterRustBuffer<PqzAnonAspLists> {
  INSTANCE;

  @Override
  public PqzAnonAspLists read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypePqzAnonAspLists.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(PqzAnonAspLists value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypePqzAnonAspLists.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(PqzAnonAspLists value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypePqzAnonAspLists.INSTANCE.write(value, buf);
    }
  }
}



