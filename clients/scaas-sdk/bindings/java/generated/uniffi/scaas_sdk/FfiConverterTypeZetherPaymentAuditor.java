package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherPaymentAuditor implements FfiConverterRustBuffer<ZetherPaymentAuditor> {
  INSTANCE;

  @Override
  public ZetherPaymentAuditor read(java.nio.ByteBuffer buf) {
    return new ZetherPaymentAuditor(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherPaymentAuditor value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.auditorUa()) +
            FfiConverterString.INSTANCE.allocationSize(value.chosen()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.toUas())
      );
  }

  @Override
  public void write(ZetherPaymentAuditor value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.auditorUa(), buf);
      FfiConverterString.INSTANCE.write(value.chosen(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.toUas(), buf);
  }
}



