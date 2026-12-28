package uniffi.scaas_sdk;


public enum FfiConverterTypePqzReceivedPage implements FfiConverterRustBuffer<PqzReceivedPage> {
  INSTANCE;

  @Override
  public PqzReceivedPage read(java.nio.ByteBuffer buf) {
    return new PqzReceivedPage(
      FfiConverterSequenceTypePqzReceived.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzReceivedPage value) {
      return (
            FfiConverterSequenceTypePqzReceived.INSTANCE.allocationSize(value.credits()) +
            FfiConverterLong.INSTANCE.allocationSize(value.keyVersion()) +
            FfiConverterLong.INSTANCE.allocationSize(value.handled()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.complete()) +
            FfiConverterLong.INSTANCE.allocationSize(value.block()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.sources())
      );
  }

  @Override
  public void write(PqzReceivedPage value, java.nio.ByteBuffer buf) {
      FfiConverterSequenceTypePqzReceived.INSTANCE.write(value.credits(), buf);
      FfiConverterLong.INSTANCE.write(value.keyVersion(), buf);
      FfiConverterLong.INSTANCE.write(value.handled(), buf);
      FfiConverterBoolean.INSTANCE.write(value.complete(), buf);
      FfiConverterLong.INSTANCE.write(value.block(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.sources(), buf);
  }
}



