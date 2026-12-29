package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypePqzAuditTax implements FfiConverterRustBuffer<PqzAuditTax> {
  INSTANCE;

  @Override
  public PqzAuditTax read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypePqzAuditTax.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(PqzAuditTax value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypePqzAuditTax.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(PqzAuditTax value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypePqzAuditTax.INSTANCE.write(value, buf);
    }
  }
}



