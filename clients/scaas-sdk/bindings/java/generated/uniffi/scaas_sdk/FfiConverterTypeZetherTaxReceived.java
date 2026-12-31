package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherTaxReceived implements FfiConverterRustBuffer<ZetherTaxReceived> {
  INSTANCE;

  @Override
  public ZetherTaxReceived read(java.nio.ByteBuffer buf) {
    return new ZetherTaxReceived(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterTypeZetherTaxReceiver.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterTypeTaxLanding.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalTypeInvoiceReference.INSTANCE.read(buf),
      FfiConverterOptionalTypeZetherSecondAuditorOf.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherTaxReceived value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.pendingSeq()) +
            FfiConverterTypeZetherTaxReceiver.INSTANCE.allocationSize(value.receiver()) +
            FfiConverterString.INSTANCE.allocationSize(value.amount()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.fromUa()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.entryRef()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.nullifier()) +
            FfiConverterByte.INSTANCE.allocationSize(value.taxClass()) +
            FfiConverterTypeTaxLanding.INSTANCE.allocationSize(value.landing()) +
            FfiConverterString.INSTANCE.allocationSize(value.payId()) +
            FfiConverterString.INSTANCE.allocationSize(value.payee()) +
            FfiConverterString.INSTANCE.allocationSize(value.taxAccount()) +
            FfiConverterOptionalTypeInvoiceReference.INSTANCE.allocationSize(value.reference()) +
            FfiConverterOptionalTypeZetherSecondAuditorOf.INSTANCE.allocationSize(value.secondAuditor())
      );
  }

  @Override
  public void write(ZetherTaxReceived value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.pendingSeq(), buf);
      FfiConverterTypeZetherTaxReceiver.INSTANCE.write(value.receiver(), buf);
      FfiConverterString.INSTANCE.write(value.amount(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.fromUa(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.entryRef(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.nullifier(), buf);
      FfiConverterByte.INSTANCE.write(value.taxClass(), buf);
      FfiConverterTypeTaxLanding.INSTANCE.write(value.landing(), buf);
      FfiConverterString.INSTANCE.write(value.payId(), buf);
      FfiConverterString.INSTANCE.write(value.payee(), buf);
      FfiConverterString.INSTANCE.write(value.taxAccount(), buf);
      FfiConverterOptionalTypeInvoiceReference.INSTANCE.write(value.reference(), buf);
      FfiConverterOptionalTypeZetherSecondAuditorOf.INSTANCE.write(value.secondAuditor(), buf);
  }
}



