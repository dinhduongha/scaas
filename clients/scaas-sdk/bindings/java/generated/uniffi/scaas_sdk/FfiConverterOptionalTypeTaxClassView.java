package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeTaxClassView implements FfiConverterRustBuffer<TaxClassView> {
  INSTANCE;

  @Override
  public TaxClassView read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeTaxClassView.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(TaxClassView value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeTaxClassView.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(TaxClassView value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeTaxClassView.INSTANCE.write(value, buf);
    }
  }
}



