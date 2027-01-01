package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherSecondAuditorOf implements FfiConverterRustBuffer<ZetherSecondAuditorOf> {
  INSTANCE;

  @Override
  public ZetherSecondAuditorOf read(java.nio.ByteBuffer buf) {
    return new ZetherSecondAuditorOf(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherSecondAuditorOf value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.ua()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.stateCopy()) +
            FfiConverterString.INSTANCE.allocationSize(value.payId())
      );
  }

  @Override
  public void write(ZetherSecondAuditorOf value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.ua(), buf);
      FfiConverterBoolean.INSTANCE.write(value.stateCopy(), buf);
      FfiConverterString.INSTANCE.write(value.payId(), buf);
  }
}



