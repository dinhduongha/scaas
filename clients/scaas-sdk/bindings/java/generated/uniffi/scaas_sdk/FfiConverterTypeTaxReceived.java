package uniffi.scaas_sdk;


public enum FfiConverterTypeTaxReceived implements FfiConverterRustBuffer<TaxReceived> {
  INSTANCE;

  @Override
  public TaxReceived read(java.nio.ByteBuffer buf) {
    return new TaxReceived(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterTypeTaxLanding.INSTANCE.read(buf),
      FfiConverterOptionalTypeInvoiceReference.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(TaxReceived value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.chainUid()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterString.INSTANCE.allocationSize(value.entryRef()) +
            FfiConverterLong.INSTANCE.allocationSize(value.block()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.from()) +
            FfiConverterString.INSTANCE.allocationSize(value.payee()) +
            FfiConverterString.INSTANCE.allocationSize(value.taxAccount()) +
            FfiConverterString.INSTANCE.allocationSize(value.payId()) +
            FfiConverterByte.INSTANCE.allocationSize(value.taxClass()) +
            FfiConverterTypeTaxLanding.INSTANCE.allocationSize(value.landing()) +
            FfiConverterOptionalTypeInvoiceReference.INSTANCE.allocationSize(value.reference()) +
            FfiConverterString.INSTANCE.allocationSize(value.shieldScale())
      );
  }

  @Override
  public void write(TaxReceived value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.chainUid(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterString.INSTANCE.write(value.entryRef(), buf);
      FfiConverterLong.INSTANCE.write(value.block(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.from(), buf);
      FfiConverterString.INSTANCE.write(value.payee(), buf);
      FfiConverterString.INSTANCE.write(value.taxAccount(), buf);
      FfiConverterString.INSTANCE.write(value.payId(), buf);
      FfiConverterByte.INSTANCE.write(value.taxClass(), buf);
      FfiConverterTypeTaxLanding.INSTANCE.write(value.landing(), buf);
      FfiConverterOptionalTypeInvoiceReference.INSTANCE.write(value.reference(), buf);
      FfiConverterString.INSTANCE.write(value.shieldScale(), buf);
  }
}



