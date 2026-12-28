package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeZetherAnonAspLists implements FfiConverterRustBuffer<ZetherAnonAspLists> {
  INSTANCE;

  @Override
  public ZetherAnonAspLists read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeZetherAnonAspLists.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(ZetherAnonAspLists value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeZetherAnonAspLists.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(ZetherAnonAspLists value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeZetherAnonAspLists.INSTANCE.write(value, buf);
    }
  }
}



