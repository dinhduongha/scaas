package uniffi.scaas_sdk;

public enum FfiConverterOptionalInt64Array implements FfiConverterRustBuffer<long[]> {
  INSTANCE;

  @Override
  public long[] read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterInt64Array.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(long[] value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterInt64Array.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(long[] value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterInt64Array.INSTANCE.write(value, buf);
    }
  }
}



