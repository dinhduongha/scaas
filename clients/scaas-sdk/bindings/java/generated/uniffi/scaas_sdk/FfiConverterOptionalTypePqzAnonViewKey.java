package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypePqzAnonViewKey implements FfiConverterRustBuffer<PqzAnonViewKey> {
  INSTANCE;

  @Override
  public PqzAnonViewKey read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypePqzAnonViewKey.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(PqzAnonViewKey value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypePqzAnonViewKey.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(PqzAnonViewKey value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypePqzAnonViewKey.INSTANCE.write(value, buf);
    }
  }
}



