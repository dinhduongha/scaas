package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypePqzAnonExit implements FfiConverterRustBuffer<PqzAnonExit> {
  INSTANCE;

  @Override
  public PqzAnonExit read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypePqzAnonExit.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(PqzAnonExit value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypePqzAnonExit.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(PqzAnonExit value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypePqzAnonExit.INSTANCE.write(value, buf);
    }
  }
}



