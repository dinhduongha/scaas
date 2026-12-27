package uniffi.scaas_sdk;


public enum FfiConverterTypeAnonOwed implements FfiConverterRustBuffer<AnonOwed> {
  INSTANCE;

  @Override
  public AnonOwed read(java.nio.ByteBuffer buf) {
    return new AnonOwed(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeAnonReceiveCall.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(AnonOwed value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.group()) +
            FfiConverterTypeAnonReceiveCall.INSTANCE.allocationSize(value.call()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterLong.INSTANCE.allocationSize(value.version()) +
            FfiConverterLong.INSTANCE.allocationSize(value.waitsFor()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.confirmed())
      );
  }

  @Override
  public void write(AnonOwed value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.group(), buf);
      FfiConverterTypeAnonReceiveCall.INSTANCE.write(value.call(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterLong.INSTANCE.write(value.version(), buf);
      FfiConverterLong.INSTANCE.write(value.waitsFor(), buf);
      FfiConverterBoolean.INSTANCE.write(value.confirmed(), buf);
  }
}



