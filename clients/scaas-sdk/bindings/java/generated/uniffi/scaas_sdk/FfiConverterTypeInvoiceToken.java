package uniffi.scaas_sdk;


public enum FfiConverterTypeInvoiceToken implements FfiConverterRustBuffer<InvoiceToken> {
  INSTANCE;

  @Override
  public InvoiceToken read(java.nio.ByteBuffer buf) {
    return new InvoiceToken(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterSequenceTypeTaxClassView.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(InvoiceToken value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.chainUid()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterString.INSTANCE.allocationSize(value.buyer()) +
            FfiConverterSequenceTypeTaxClassView.INSTANCE.allocationSize(value.classes()) +
            FfiConverterString.INSTANCE.allocationSize(value.shieldScale())
      );
  }

  @Override
  public void write(InvoiceToken value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.chainUid(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterString.INSTANCE.write(value.buyer(), buf);
      FfiConverterSequenceTypeTaxClassView.INSTANCE.write(value.classes(), buf);
      FfiConverterString.INSTANCE.write(value.shieldScale(), buf);
  }
}



