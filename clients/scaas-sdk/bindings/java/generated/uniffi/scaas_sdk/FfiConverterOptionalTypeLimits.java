package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeLimits implements FfiConverterRustBuffer<Limits> {
  INSTANCE;

  @Override
  public Limits read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeLimits.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(Limits value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeLimits.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(Limits value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeLimits.INSTANCE.write(value, buf);
    }
  }
}



