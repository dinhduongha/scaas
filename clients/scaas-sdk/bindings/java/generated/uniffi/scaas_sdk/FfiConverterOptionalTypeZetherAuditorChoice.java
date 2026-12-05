package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeZetherAuditorChoice implements FfiConverterRustBuffer<ZetherAuditorChoice> {
  INSTANCE;

  @Override
  public ZetherAuditorChoice read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeZetherAuditorChoice.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(ZetherAuditorChoice value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeZetherAuditorChoice.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(ZetherAuditorChoice value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeZetherAuditorChoice.INSTANCE.write(value, buf);
    }
  }
}



