package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeZetherAnonTaxDetail implements FfiConverterRustBuffer<ZetherAnonTaxDetail> {
  INSTANCE;

  @Override
  public ZetherAnonTaxDetail read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeZetherAnonTaxDetail.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(ZetherAnonTaxDetail value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeZetherAnonTaxDetail.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(ZetherAnonTaxDetail value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeZetherAnonTaxDetail.INSTANCE.write(value, buf);
    }
  }
}



