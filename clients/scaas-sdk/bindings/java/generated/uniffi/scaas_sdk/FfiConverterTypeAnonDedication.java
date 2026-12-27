package uniffi.scaas_sdk;


public enum FfiConverterTypeAnonDedication implements FfiConverterRustBuffer<AnonDedication> {
  INSTANCE;

  @Override
  public AnonDedication read(java.nio.ByteBuffer buf) {
    return new AnonDedication(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(AnonDedication value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.chainUid()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterLong.INSTANCE.allocationSize(value.version())
      );
  }

  @Override
  public void write(AnonDedication value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.chainUid(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterLong.INSTANCE.write(value.version(), buf);
  }
}



