package uniffi.scaas_sdk;


public enum FfiConverterTypePqzTaxSentAmounts implements FfiConverterRustBuffer<PqzTaxSentAmounts> {
  INSTANCE;

  @Override
  public PqzTaxSentAmounts read(java.nio.ByteBuffer buf) {
    return new PqzTaxSentAmounts(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzTaxSentAmounts value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.net()) +
            FfiConverterString.INSTANCE.allocationSize(value.tax()) +
            FfiConverterString.INSTANCE.allocationSize(value.hiddenFee())
      );
  }

  @Override
  public void write(PqzTaxSentAmounts value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.net(), buf);
      FfiConverterString.INSTANCE.write(value.tax(), buf);
      FfiConverterString.INSTANCE.write(value.hiddenFee(), buf);
  }
}



