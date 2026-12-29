package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypePqzAnonOwnSteps implements FfiConverterRustBuffer<PqzAnonOwnSteps> {
  INSTANCE;

  @Override
  public PqzAnonOwnSteps read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypePqzAnonOwnSteps.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(PqzAnonOwnSteps value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypePqzAnonOwnSteps.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(PqzAnonOwnSteps value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypePqzAnonOwnSteps.INSTANCE.write(value, buf);
    }
  }
}



