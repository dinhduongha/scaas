package uniffi.scaas_sdk;


public enum FfiConverterTypePqzSecondAuditorOf implements FfiConverterRustBuffer<PqzSecondAuditorOf> {
  INSTANCE;

  @Override
  public PqzSecondAuditorOf read(java.nio.ByteBuffer buf) {
    return new PqzSecondAuditorOf(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzSecondAuditorOf value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.ua()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.stateCopy()) +
            FfiConverterString.INSTANCE.allocationSize(value.payId())
      );
  }

  @Override
  public void write(PqzSecondAuditorOf value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.ua(), buf);
      FfiConverterBoolean.INSTANCE.write(value.stateCopy(), buf);
      FfiConverterString.INSTANCE.write(value.payId(), buf);
  }
}



