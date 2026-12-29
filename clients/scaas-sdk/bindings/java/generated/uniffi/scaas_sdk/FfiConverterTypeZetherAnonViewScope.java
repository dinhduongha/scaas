package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonViewScope implements FfiConverterRustBuffer<ZetherAnonViewScope> {
  INSTANCE;

  @Override
  public ZetherAnonViewScope read(java.nio.ByteBuffer buf) {
    return new ZetherAnonViewScope(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonTier.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonViewScope value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.seed()) +
            FfiConverterString.INSTANCE.allocationSize(value.ua()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterTypeZetherAnonTier.INSTANCE.allocationSize(value.tier()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.version())
      );
  }

  @Override
  public void write(ZetherAnonViewScope value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.seed(), buf);
      FfiConverterString.INSTANCE.write(value.ua(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterTypeZetherAnonTier.INSTANCE.write(value.tier(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.version(), buf);
  }
}



