package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeZetherAnonExit implements FfiConverterRustBuffer<ZetherAnonExit> {
  INSTANCE;

  @Override
  public ZetherAnonExit read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeZetherAnonExit.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(ZetherAnonExit value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeZetherAnonExit.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(ZetherAnonExit value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeZetherAnonExit.INSTANCE.write(value, buf);
    }
  }
}



