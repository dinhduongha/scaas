package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonTaxPaid implements FfiConverterRustBuffer<PqzAnonTaxPaid> {
  INSTANCE;

  @Override
  public PqzAnonTaxPaid read(java.nio.ByteBuffer buf) {
    return new PqzAnonTaxPaid(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypePqzTaxSentAmounts.INSTANCE.read(buf),
      FfiConverterTypeTaxSentReference.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonTaxPaid value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.payee()) +
            FfiConverterString.INSTANCE.allocationSize(value.taxAccount()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.feePayee()) +
            FfiConverterByte.INSTANCE.allocationSize(value.taxClass()) +
            FfiConverterString.INSTANCE.allocationSize(value.payId()) +
            FfiConverterTypePqzTaxSentAmounts.INSTANCE.allocationSize(value.amounts()) +
            FfiConverterTypeTaxSentReference.INSTANCE.allocationSize(value.reference())
      );
  }

  @Override
  public void write(PqzAnonTaxPaid value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.payee(), buf);
      FfiConverterString.INSTANCE.write(value.taxAccount(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.feePayee(), buf);
      FfiConverterByte.INSTANCE.write(value.taxClass(), buf);
      FfiConverterString.INSTANCE.write(value.payId(), buf);
      FfiConverterTypePqzTaxSentAmounts.INSTANCE.write(value.amounts(), buf);
      FfiConverterTypeTaxSentReference.INSTANCE.write(value.reference(), buf);
  }
}



