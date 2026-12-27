package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeAnonReceive implements FfiConverterRustBuffer<AnonReceive> {
  INSTANCE;

  @Override
  public AnonReceive read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeAnonReceive.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(AnonReceive value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeAnonReceive.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(AnonReceive value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeAnonReceive.INSTANCE.write(value, buf);
    }
  }
}



