package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypePqzAnonOwedBy implements FfiConverterRustBuffer<PqzAnonOwedBy> {
  INSTANCE;

  @Override
  public PqzAnonOwedBy read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypePqzAnonOwedBy.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(PqzAnonOwedBy value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypePqzAnonOwedBy.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(PqzAnonOwedBy value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypePqzAnonOwedBy.INSTANCE.write(value, buf);
    }
  }
}



