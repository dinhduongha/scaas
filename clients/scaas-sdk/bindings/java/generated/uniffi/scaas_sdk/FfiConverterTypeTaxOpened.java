package uniffi.scaas_sdk;


public enum FfiConverterTypeTaxOpened implements FfiConverterRustBuffer<TaxOpened> {
  INSTANCE;

  @Override
  public TaxOpened read(java.nio.ByteBuffer buf) {
    return new TaxOpened(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(TaxOpened value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.net()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.tax())
      );
  }

  @Override
  public void write(TaxOpened value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.net(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.tax(), buf);
  }
}



