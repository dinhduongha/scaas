package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherPaymentAuditors implements FfiConverterRustBuffer<ZetherPaymentAuditors> {
  INSTANCE;

  @Override
  public ZetherPaymentAuditors read(java.nio.ByteBuffer buf) {
    return new ZetherPaymentAuditors(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf),
      FfiConverterOptionalTypeZetherAuditorOf.INSTANCE.read(buf),
      FfiConverterByte.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherPaymentAuditors value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterString.INSTANCE.allocationSize(value.fromUa()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.toUas()) +
            FfiConverterOptionalTypeZetherAuditorOf.INSTANCE.allocationSize(value.auditorOf()) +
            FfiConverterByte.INSTANCE.allocationSize(value.auditorCheck())
      );
  }

  @Override
  public void write(ZetherPaymentAuditors value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterString.INSTANCE.write(value.fromUa(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.toUas(), buf);
      FfiConverterOptionalTypeZetherAuditorOf.INSTANCE.write(value.auditorOf(), buf);
      FfiConverterByte.INSTANCE.write(value.auditorCheck(), buf);
  }
}



