package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherTaxSentPayment implements FfiConverterRustBuffer<ZetherTaxSentPayment> {
  INSTANCE;

  @Override
  public ZetherTaxSentPayment read(java.nio.ByteBuffer buf) {
    return new ZetherTaxSentPayment(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeTaxSentReference.INSTANCE.read(buf),
      FfiConverterTypeTaxSentReference.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherTaxSentPayment value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.sendCounter()) +
            FfiConverterString.INSTANCE.allocationSize(value.entryRef()) +
            FfiConverterByte.INSTANCE.allocationSize(value.taxClass()) +
            FfiConverterString.INSTANCE.allocationSize(value.payee()) +
            FfiConverterString.INSTANCE.allocationSize(value.taxAccount()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.feePayee()) +
            FfiConverterString.INSTANCE.allocationSize(value.payId()) +
            FfiConverterString.INSTANCE.allocationSize(value.net()) +
            FfiConverterString.INSTANCE.allocationSize(value.tax()) +
            FfiConverterString.INSTANCE.allocationSize(value.hiddenFee()) +
            FfiConverterTypeTaxSentReference.INSTANCE.allocationSize(value.payeeReference()) +
            FfiConverterTypeTaxSentReference.INSTANCE.allocationSize(value.taxReference()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.secondAuditor())
      );
  }

  @Override
  public void write(ZetherTaxSentPayment value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.sendCounter(), buf);
      FfiConverterString.INSTANCE.write(value.entryRef(), buf);
      FfiConverterByte.INSTANCE.write(value.taxClass(), buf);
      FfiConverterString.INSTANCE.write(value.payee(), buf);
      FfiConverterString.INSTANCE.write(value.taxAccount(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.feePayee(), buf);
      FfiConverterString.INSTANCE.write(value.payId(), buf);
      FfiConverterString.INSTANCE.write(value.net(), buf);
      FfiConverterString.INSTANCE.write(value.tax(), buf);
      FfiConverterString.INSTANCE.write(value.hiddenFee(), buf);
      FfiConverterTypeTaxSentReference.INSTANCE.write(value.payeeReference(), buf);
      FfiConverterTypeTaxSentReference.INSTANCE.write(value.taxReference(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.secondAuditor(), buf);
  }
}



