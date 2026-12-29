package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeZetherHiddenFee implements FfiConverterRustBuffer<ZetherHiddenFee> {
  INSTANCE;

  @Override
  public ZetherHiddenFee read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeZetherHiddenFee.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(ZetherHiddenFee value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeZetherHiddenFee.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(ZetherHiddenFee value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeZetherHiddenFee.INSTANCE.write(value, buf);
    }
  }
}



