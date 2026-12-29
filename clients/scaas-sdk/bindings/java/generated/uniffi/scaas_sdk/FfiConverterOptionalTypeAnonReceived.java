package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeAnonReceived implements FfiConverterRustBuffer<AnonReceived> {
  INSTANCE;

  @Override
  public AnonReceived read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeAnonReceived.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(AnonReceived value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeAnonReceived.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(AnonReceived value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeAnonReceived.INSTANCE.write(value, buf);
    }
  }
}



