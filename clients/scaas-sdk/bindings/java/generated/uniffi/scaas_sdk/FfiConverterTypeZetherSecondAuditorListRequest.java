package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherSecondAuditorListRequest implements FfiConverterRustBuffer<ZetherSecondAuditorListRequest> {
  INSTANCE;

  @Override
  public ZetherSecondAuditorListRequest read(java.nio.ByteBuffer buf) {
    return new ZetherSecondAuditorListRequest(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherSecondAuditorListRequest value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterString.INSTANCE.allocationSize(value.ua()) +
            FfiConverterLong.INSTANCE.allocationSize(value.from())
      );
  }

  @Override
  public void write(ZetherSecondAuditorListRequest value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterString.INSTANCE.write(value.ua(), buf);
      FfiConverterLong.INSTANCE.write(value.from(), buf);
  }
}



