package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeZetherAnonRelayer implements FfiConverterRustBuffer<ZetherAnonRelayer> {
  INSTANCE;

  @Override
  public ZetherAnonRelayer read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeZetherAnonRelayer.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(ZetherAnonRelayer value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeZetherAnonRelayer.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(ZetherAnonRelayer value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeZetherAnonRelayer.INSTANCE.write(value, buf);
    }
  }
}



