package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeZetherAuditTax implements FfiConverterRustBuffer<ZetherAuditTax> {
  INSTANCE;

  @Override
  public ZetherAuditTax read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeZetherAuditTax.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(ZetherAuditTax value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeZetherAuditTax.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(ZetherAuditTax value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeZetherAuditTax.INSTANCE.write(value, buf);
    }
  }
}



