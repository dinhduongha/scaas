package uniffi.scaas_sdk;


public enum FfiConverterTypeTaxFit implements FfiConverterRustBuffer<TaxFit> {
  INSTANCE;

  @Override
  public TaxFit read(java.nio.ByteBuffer buf) {
    return new TaxFit(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterSequenceTypeTaxFitOffer.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(TaxFit value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.regularGas()) +
            FfiConverterLong.INSTANCE.allocationSize(value.totalGas()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.regularCap()) +
            FfiConverterLong.INSTANCE.allocationSize(value.blockGasLimit()) +
            FfiConverterSequenceTypeTaxFitOffer.INSTANCE.allocationSize(value.fits())
      );
  }

  @Override
  public void write(TaxFit value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.regularGas(), buf);
      FfiConverterLong.INSTANCE.write(value.totalGas(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.regularCap(), buf);
      FfiConverterLong.INSTANCE.write(value.blockGasLimit(), buf);
      FfiConverterSequenceTypeTaxFitOffer.INSTANCE.write(value.fits(), buf);
  }
}



