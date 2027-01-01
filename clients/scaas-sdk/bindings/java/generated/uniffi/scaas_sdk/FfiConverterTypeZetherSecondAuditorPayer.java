package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherSecondAuditorPayer implements FfiConverterRustBuffer<ZetherSecondAuditorPayer> {
  INSTANCE;

  @Override
  public ZetherSecondAuditorPayer read(java.nio.ByteBuffer buf) {
    return new ZetherSecondAuditorPayer(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherSecondAuditorPayer value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.ua()) +
            FfiConverterLong.INSTANCE.allocationSize(value.sendCounter())
      );
  }

  @Override
  public void write(ZetherSecondAuditorPayer value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.ua(), buf);
      FfiConverterLong.INSTANCE.write(value.sendCounter(), buf);
  }
}



