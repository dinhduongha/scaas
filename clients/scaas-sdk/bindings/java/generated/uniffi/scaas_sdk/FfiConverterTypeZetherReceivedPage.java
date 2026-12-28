package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherReceivedPage implements FfiConverterRustBuffer<ZetherReceivedPage> {
  INSTANCE;

  @Override
  public ZetherReceivedPage read(java.nio.ByteBuffer buf) {
    return new ZetherReceivedPage(
      FfiConverterSequenceTypeZetherReceived.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherReceivedPage value) {
      return (
            FfiConverterSequenceTypeZetherReceived.INSTANCE.allocationSize(value.credits()) +
            FfiConverterLong.INSTANCE.allocationSize(value.handled()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.complete()) +
            FfiConverterLong.INSTANCE.allocationSize(value.block()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.sources())
      );
  }

  @Override
  public void write(ZetherReceivedPage value, java.nio.ByteBuffer buf) {
      FfiConverterSequenceTypeZetherReceived.INSTANCE.write(value.credits(), buf);
      FfiConverterLong.INSTANCE.write(value.handled(), buf);
      FfiConverterBoolean.INSTANCE.write(value.complete(), buf);
      FfiConverterLong.INSTANCE.write(value.block(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.sources(), buf);
  }
}



