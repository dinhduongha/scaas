package uniffi.scaas_sdk;


public enum FfiConverterTypeTaxLanding implements FfiConverterRustBuffer<TaxLanding> {
  INSTANCE;

  @Override
  public TaxLanding read(java.nio.ByteBuffer buf) {
    return new TaxLanding(
      FfiConverterTypeTaxClassView.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(TaxLanding value) {
      return (
            FfiConverterTypeTaxClassView.INSTANCE.allocationSize(value.terms()) +
            FfiConverterLong.INSTANCE.allocationSize(value.minAmt()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.feeRateMinPpm()) +
            FfiConverterLong.INSTANCE.allocationSize(value.feeFloor()) +
            FfiConverterString.INSTANCE.allocationSize(value.fee())
      );
  }

  @Override
  public void write(TaxLanding value, java.nio.ByteBuffer buf) {
      FfiConverterTypeTaxClassView.INSTANCE.write(value.terms(), buf);
      FfiConverterLong.INSTANCE.write(value.minAmt(), buf);
      FfiConverterInteger.INSTANCE.write(value.feeRateMinPpm(), buf);
      FfiConverterLong.INSTANCE.write(value.feeFloor(), buf);
      FfiConverterString.INSTANCE.write(value.fee(), buf);
  }
}



