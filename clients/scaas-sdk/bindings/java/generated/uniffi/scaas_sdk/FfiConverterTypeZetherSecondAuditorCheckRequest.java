package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherSecondAuditorCheckRequest implements FfiConverterRustBuffer<ZetherSecondAuditorCheckRequest> {
  INSTANCE;

  @Override
  public ZetherSecondAuditorCheckRequest read(java.nio.ByteBuffer buf) {
    return new ZetherSecondAuditorCheckRequest(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherSecondAuditorCheckRequest value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.y()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterString.INSTANCE.allocationSize(value.entryRef())
      );
  }

  @Override
  public void write(ZetherSecondAuditorCheckRequest value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.y(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterString.INSTANCE.write(value.entryRef(), buf);
  }
}



