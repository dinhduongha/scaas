package uniffi.scaas_sdk;


public enum FfiConverterTypePaymentKemAttrs implements FfiConverterRustBuffer<PaymentKemAttrs> {
  INSTANCE;

  @Override
  public PaymentKemAttrs read(java.nio.ByteBuffer buf) {
    return new PaymentKemAttrs(
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PaymentKemAttrs value) {
      return (
            FfiConverterBoolean.INSTANCE.allocationSize(value.zetherPool()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.pqzPool())
      );
  }

  @Override
  public void write(PaymentKemAttrs value, java.nio.ByteBuffer buf) {
      FfiConverterBoolean.INSTANCE.write(value.zetherPool(), buf);
      FfiConverterBoolean.INSTANCE.write(value.pqzPool(), buf);
  }
}



