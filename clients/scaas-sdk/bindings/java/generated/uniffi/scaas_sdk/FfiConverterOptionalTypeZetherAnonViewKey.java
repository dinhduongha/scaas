package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeZetherAnonViewKey implements FfiConverterRustBuffer<ZetherAnonViewKey> {
  INSTANCE;

  @Override
  public ZetherAnonViewKey read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeZetherAnonViewKey.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(ZetherAnonViewKey value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeZetherAnonViewKey.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(ZetherAnonViewKey value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeZetherAnonViewKey.INSTANCE.write(value, buf);
    }
  }
}



