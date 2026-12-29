package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherTaxSent implements FfiConverterRustBuffer<ZetherTaxSent> {
  INSTANCE;

  @Override
  public ZetherTaxSent read(java.nio.ByteBuffer buf) {
    return new ZetherTaxSent(
      FfiConverterSequenceTypeZetherTaxSentPayment.INSTANCE.read(buf),
      FfiConverterInt64Array.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherTaxSent value) {
      return (
            FfiConverterSequenceTypeZetherTaxSentPayment.INSTANCE.allocationSize(value.payments()) +
            FfiConverterInt64Array.INSTANCE.allocationSize(value.refused()) +
            FfiConverterLong.INSTANCE.allocationSize(value.next()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.complete()) +
            FfiConverterLong.INSTANCE.allocationSize(value.block()) +
            FfiConverterString.INSTANCE.allocationSize(value.blockHash())
      );
  }

  @Override
  public void write(ZetherTaxSent value, java.nio.ByteBuffer buf) {
      FfiConverterSequenceTypeZetherTaxSentPayment.INSTANCE.write(value.payments(), buf);
      FfiConverterInt64Array.INSTANCE.write(value.refused(), buf);
      FfiConverterLong.INSTANCE.write(value.next(), buf);
      FfiConverterBoolean.INSTANCE.write(value.complete(), buf);
      FfiConverterLong.INSTANCE.write(value.block(), buf);
      FfiConverterString.INSTANCE.write(value.blockHash(), buf);
  }
}



