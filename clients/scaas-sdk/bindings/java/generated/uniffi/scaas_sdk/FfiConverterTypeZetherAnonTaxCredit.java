package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonTaxCredit implements FfiConverterRustBuffer<ZetherAnonTaxCredit> {
  INSTANCE;

  @Override
  public ZetherAnonTaxCredit read(java.nio.ByteBuffer buf) {
    return new ZetherAnonTaxCredit(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeZetherTaxReceiver.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonAmount.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalTypeInvoiceReference.INSTANCE.read(buf),
      FfiConverterOptionalTypeZetherSecondAuditorOf.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonTaxCredit value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.nf()) +
            FfiConverterTypeZetherTaxReceiver.INSTANCE.allocationSize(value.receiver()) +
            FfiConverterTypeZetherAnonAmount.INSTANCE.allocationSize(value.amount()) +
            FfiConverterString.INSTANCE.allocationSize(value.payee()) +
            FfiConverterString.INSTANCE.allocationSize(value.taxAccount()) +
            FfiConverterByte.INSTANCE.allocationSize(value.taxClass()) +
            FfiConverterString.INSTANCE.allocationSize(value.payId()) +
            FfiConverterOptionalTypeInvoiceReference.INSTANCE.allocationSize(value.reference()) +
            FfiConverterOptionalTypeZetherSecondAuditorOf.INSTANCE.allocationSize(value.secondAuditor())
      );
  }

  @Override
  public void write(ZetherAnonTaxCredit value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.nf(), buf);
      FfiConverterTypeZetherTaxReceiver.INSTANCE.write(value.receiver(), buf);
      FfiConverterTypeZetherAnonAmount.INSTANCE.write(value.amount(), buf);
      FfiConverterString.INSTANCE.write(value.payee(), buf);
      FfiConverterString.INSTANCE.write(value.taxAccount(), buf);
      FfiConverterByte.INSTANCE.write(value.taxClass(), buf);
      FfiConverterString.INSTANCE.write(value.payId(), buf);
      FfiConverterOptionalTypeInvoiceReference.INSTANCE.write(value.reference(), buf);
      FfiConverterOptionalTypeZetherSecondAuditorOf.INSTANCE.write(value.secondAuditor(), buf);
  }
}



