package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeZetherAnonGroupDeposit implements FfiConverterRustBuffer<ZetherAnonGroupDeposit> {
  INSTANCE;

  @Override
  public ZetherAnonGroupDeposit read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeZetherAnonGroupDeposit.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(ZetherAnonGroupDeposit value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeZetherAnonGroupDeposit.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(ZetherAnonGroupDeposit value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeZetherAnonGroupDeposit.INSTANCE.write(value, buf);
    }
  }
}



