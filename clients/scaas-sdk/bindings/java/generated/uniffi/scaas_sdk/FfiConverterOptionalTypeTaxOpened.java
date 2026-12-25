package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeTaxOpened implements FfiConverterRustBuffer<TaxOpened> {
  INSTANCE;

  @Override
  public TaxOpened read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeTaxOpened.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(TaxOpened value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeTaxOpened.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(TaxOpened value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeTaxOpened.INSTANCE.write(value, buf);
    }
  }
}



