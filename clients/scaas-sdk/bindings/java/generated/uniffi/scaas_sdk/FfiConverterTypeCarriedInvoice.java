package uniffi.scaas_sdk;


public enum FfiConverterTypeCarriedInvoice implements FfiConverterRustBuffer<CarriedInvoice> {
  INSTANCE;

  @Override
  public CarriedInvoice read(java.nio.ByteBuffer buf) {
    return new CarriedInvoice(
      FfiConverterTypeIssuedInvoice.INSTANCE.read(buf),
      FfiConverterTypeInvoiceSignature.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(CarriedInvoice value) {
      return (
            FfiConverterTypeIssuedInvoice.INSTANCE.allocationSize(value.invoice()) +
            FfiConverterTypeInvoiceSignature.INSTANCE.allocationSize(value.signature()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.fromChat())
      );
  }

  @Override
  public void write(CarriedInvoice value, java.nio.ByteBuffer buf) {
      FfiConverterTypeIssuedInvoice.INSTANCE.write(value.invoice(), buf);
      FfiConverterTypeInvoiceSignature.INSTANCE.write(value.signature(), buf);
      FfiConverterBoolean.INSTANCE.write(value.fromChat(), buf);
  }
}



