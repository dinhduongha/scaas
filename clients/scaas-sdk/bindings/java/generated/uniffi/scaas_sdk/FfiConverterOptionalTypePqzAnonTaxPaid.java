package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypePqzAnonTaxPaid implements FfiConverterRustBuffer<PqzAnonTaxPaid> {
  INSTANCE;

  @Override
  public PqzAnonTaxPaid read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypePqzAnonTaxPaid.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(PqzAnonTaxPaid value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypePqzAnonTaxPaid.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(PqzAnonTaxPaid value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypePqzAnonTaxPaid.INSTANCE.write(value, buf);
    }
  }
}



