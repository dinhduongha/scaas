package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeZetherSecondAuditorPayer implements FfiConverterRustBuffer<ZetherSecondAuditorPayer> {
  INSTANCE;

  @Override
  public ZetherSecondAuditorPayer read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeZetherSecondAuditorPayer.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(ZetherSecondAuditorPayer value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeZetherSecondAuditorPayer.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(ZetherSecondAuditorPayer value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeZetherSecondAuditorPayer.INSTANCE.write(value, buf);
    }
  }
}



