package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeTaxFit implements FfiConverterRustBuffer<TaxFit> {
  INSTANCE;

  @Override
  public TaxFit read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeTaxFit.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(TaxFit value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeTaxFit.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(TaxFit value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeTaxFit.INSTANCE.write(value, buf);
    }
  }
}



