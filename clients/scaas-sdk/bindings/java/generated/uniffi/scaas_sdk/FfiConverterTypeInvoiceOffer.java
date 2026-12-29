package uniffi.scaas_sdk;


public enum FfiConverterTypeInvoiceOffer implements FfiConverterRustBuffer<InvoiceOffer> {
  INSTANCE;

  @Override
  public InvoiceOffer read(java.nio.ByteBuffer buf) {
    return new InvoiceOffer(
      FfiConverterSequenceTypeTaxClassView.INSTANCE.read(buf),
      FfiConverterSequenceTypeTaxClassView.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(InvoiceOffer value) {
      return (
            FfiConverterSequenceTypeTaxClassView.INSTANCE.allocationSize(value.classes()) +
            FfiConverterSequenceTypeTaxClassView.INSTANCE.allocationSize(value.retired()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.untaxed()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.price()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.priceFixed()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.signed())
      );
  }

  @Override
  public void write(InvoiceOffer value, java.nio.ByteBuffer buf) {
      FfiConverterSequenceTypeTaxClassView.INSTANCE.write(value.classes(), buf);
      FfiConverterSequenceTypeTaxClassView.INSTANCE.write(value.retired(), buf);
      FfiConverterBoolean.INSTANCE.write(value.untaxed(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.price(), buf);
      FfiConverterBoolean.INSTANCE.write(value.priceFixed(), buf);
      FfiConverterBoolean.INSTANCE.write(value.signed(), buf);
  }
}



