package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonTaxTerms implements FfiConverterRustBuffer<PqzAnonTaxTerms> {
  INSTANCE;

  @Override
  public PqzAnonTaxTerms read(java.nio.ByteBuffer buf) {
    return new PqzAnonTaxTerms(
      FfiConverterTypePqzTaxPay.INSTANCE.read(buf),
      FfiConverterOptionalTypePqzHiddenFee.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterTypePqzTaxReference.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonTaxTerms value) {
      return (
            FfiConverterTypePqzTaxPay.INSTANCE.allocationSize(value.pay()) +
            FfiConverterOptionalTypePqzHiddenFee.INSTANCE.allocationSize(value.hiddenFee()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.quote()) +
            FfiConverterTypePqzTaxReference.INSTANCE.allocationSize(value.reference())
      );
  }

  @Override
  public void write(PqzAnonTaxTerms value, java.nio.ByteBuffer buf) {
      FfiConverterTypePqzTaxPay.INSTANCE.write(value.pay(), buf);
      FfiConverterOptionalTypePqzHiddenFee.INSTANCE.write(value.hiddenFee(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.quote(), buf);
      FfiConverterTypePqzTaxReference.INSTANCE.write(value.reference(), buf);
  }
}



