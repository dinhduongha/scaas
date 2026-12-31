package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeZetherSecondAuditor implements FfiConverterRustBuffer<ZetherSecondAuditor> {
  INSTANCE;

  @Override
  public ZetherSecondAuditor read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeZetherSecondAuditor.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(ZetherSecondAuditor value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeZetherSecondAuditor.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(ZetherSecondAuditor value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeZetherSecondAuditor.INSTANCE.write(value, buf);
    }
  }
}



