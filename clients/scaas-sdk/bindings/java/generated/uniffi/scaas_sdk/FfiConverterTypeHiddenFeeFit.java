package uniffi.scaas_sdk;


public enum FfiConverterTypeHiddenFeeFit implements FfiConverterRustBuffer<HiddenFeeFit> {
  INSTANCE;

  @Override
  public HiddenFeeFit read(java.nio.ByteBuffer buf) {
    return new HiddenFeeFit(
      FfiConverterTypeTaxFit.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(HiddenFeeFit value) {
      return (
            FfiConverterTypeTaxFit.INSTANCE.allocationSize(value.hidden()) +
            FfiConverterLong.INSTANCE.allocationSize(value.publicRegularGas()) +
            FfiConverterLong.INSTANCE.allocationSize(value.publicTotalGas())
      );
  }

  @Override
  public void write(HiddenFeeFit value, java.nio.ByteBuffer buf) {
      FfiConverterTypeTaxFit.INSTANCE.write(value.hidden(), buf);
      FfiConverterLong.INSTANCE.write(value.publicRegularGas(), buf);
      FfiConverterLong.INSTANCE.write(value.publicTotalGas(), buf);
  }
}



