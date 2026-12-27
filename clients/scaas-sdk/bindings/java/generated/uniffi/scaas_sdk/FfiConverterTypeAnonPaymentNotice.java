package uniffi.scaas_sdk;


public enum FfiConverterTypeAnonPaymentNotice implements FfiConverterRustBuffer<AnonPaymentNotice> {
  INSTANCE;

  @Override
  public AnonPaymentNotice read(java.nio.ByteBuffer buf) {
    return new AnonPaymentNotice(
      FfiConverterOptionalLong.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(AnonPaymentNotice value) {
      return (
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.published()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.pending())
      );
  }

  @Override
  public void write(AnonPaymentNotice value, java.nio.ByteBuffer buf) {
      FfiConverterOptionalLong.INSTANCE.write(value.published(), buf);
      FfiConverterBoolean.INSTANCE.write(value.pending(), buf);
  }
}



