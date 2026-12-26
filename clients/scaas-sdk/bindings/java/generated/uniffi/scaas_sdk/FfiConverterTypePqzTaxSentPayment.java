package uniffi.scaas_sdk;


public enum FfiConverterTypePqzTaxSentPayment implements FfiConverterRustBuffer<PqzTaxSentPayment> {
  INSTANCE;

  @Override
  public PqzTaxSentPayment read(java.nio.ByteBuffer buf) {
    return new PqzTaxSentPayment(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalTypePqzTaxSentAmounts.INSTANCE.read(buf),
      FfiConverterTypeTaxSentReference.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzTaxSentPayment value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.sendCounter()) +
            FfiConverterString.INSTANCE.allocationSize(value.entryRef()) +
            FfiConverterByte.INSTANCE.allocationSize(value.taxClass()) +
            FfiConverterString.INSTANCE.allocationSize(value.payee()) +
            FfiConverterString.INSTANCE.allocationSize(value.taxAccount()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.feePayee()) +
            FfiConverterString.INSTANCE.allocationSize(value.payId()) +
            FfiConverterString.INSTANCE.allocationSize(value.balanceLeft()) +
            FfiConverterOptionalTypePqzTaxSentAmounts.INSTANCE.allocationSize(value.amounts()) +
            FfiConverterTypeTaxSentReference.INSTANCE.allocationSize(value.reference())
      );
  }

  @Override
  public void write(PqzTaxSentPayment value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.sendCounter(), buf);
      FfiConverterString.INSTANCE.write(value.entryRef(), buf);
      FfiConverterByte.INSTANCE.write(value.taxClass(), buf);
      FfiConverterString.INSTANCE.write(value.payee(), buf);
      FfiConverterString.INSTANCE.write(value.taxAccount(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.feePayee(), buf);
      FfiConverterString.INSTANCE.write(value.payId(), buf);
      FfiConverterString.INSTANCE.write(value.balanceLeft(), buf);
      FfiConverterOptionalTypePqzTaxSentAmounts.INSTANCE.write(value.amounts(), buf);
      FfiConverterTypeTaxSentReference.INSTANCE.write(value.reference(), buf);
  }
}



