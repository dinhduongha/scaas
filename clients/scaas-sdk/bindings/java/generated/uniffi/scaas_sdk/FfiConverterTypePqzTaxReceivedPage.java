package uniffi.scaas_sdk;


public enum FfiConverterTypePqzTaxReceivedPage implements FfiConverterRustBuffer<PqzTaxReceivedPage> {
  INSTANCE;

  @Override
  public PqzTaxReceivedPage read(java.nio.ByteBuffer buf) {
    return new PqzTaxReceivedPage(
      FfiConverterSequenceTypeTaxReceived.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzTaxReceivedPage value) {
      return (
            FfiConverterSequenceTypeTaxReceived.INSTANCE.allocationSize(value.received()) +
            FfiConverterLong.INSTANCE.allocationSize(value.keyVersion()) +
            FfiConverterLong.INSTANCE.allocationSize(value.handled()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.complete()) +
            FfiConverterLong.INSTANCE.allocationSize(value.block()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.sources())
      );
  }

  @Override
  public void write(PqzTaxReceivedPage value, java.nio.ByteBuffer buf) {
      FfiConverterSequenceTypeTaxReceived.INSTANCE.write(value.received(), buf);
      FfiConverterLong.INSTANCE.write(value.keyVersion(), buf);
      FfiConverterLong.INSTANCE.write(value.handled(), buf);
      FfiConverterBoolean.INSTANCE.write(value.complete(), buf);
      FfiConverterLong.INSTANCE.write(value.block(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.sources(), buf);
  }
}



