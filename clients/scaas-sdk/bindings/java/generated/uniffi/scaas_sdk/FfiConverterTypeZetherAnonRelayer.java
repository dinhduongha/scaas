package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonRelayer implements FfiConverterRustBuffer<ZetherAnonRelayer> {
  INSTANCE;

  @Override
  public ZetherAnonRelayer read(java.nio.ByteBuffer buf) {
    return new ZetherAnonRelayer(
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonRelayer value) {
      return (
            FfiConverterInteger.INSTANCE.allocationSize(value.gateway()) +
            FfiConverterString.INSTANCE.allocationSize(value.relayer()) +
            FfiConverterString.INSTANCE.allocationSize(value.fee())
      );
  }

  @Override
  public void write(ZetherAnonRelayer value, java.nio.ByteBuffer buf) {
      FfiConverterInteger.INSTANCE.write(value.gateway(), buf);
      FfiConverterString.INSTANCE.write(value.relayer(), buf);
      FfiConverterString.INSTANCE.write(value.fee(), buf);
  }
}



