package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypePqzAnonApart implements FfiConverterRustBuffer<PqzAnonApart> {
  INSTANCE;

  @Override
  public PqzAnonApart read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypePqzAnonApart.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(PqzAnonApart value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypePqzAnonApart.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(PqzAnonApart value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypePqzAnonApart.INSTANCE.write(value, buf);
    }
  }
}



