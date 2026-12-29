package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeTaxChoice implements FfiConverterRustBuffer<TaxChoice> {
  INSTANCE;

  @Override
  public TaxChoice read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeTaxChoice.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(TaxChoice value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeTaxChoice.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(TaxChoice value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeTaxChoice.INSTANCE.write(value, buf);
    }
  }
}



