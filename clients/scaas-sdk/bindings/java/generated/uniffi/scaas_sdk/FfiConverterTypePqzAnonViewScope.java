package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonViewScope implements FfiConverterRustBuffer<PqzAnonViewScope> {
  INSTANCE;

  @Override
  public PqzAnonViewScope read(java.nio.ByteBuffer buf) {
    return new PqzAnonViewScope(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypePqzAnonTier.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonViewScope value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.seed()) +
            FfiConverterString.INSTANCE.allocationSize(value.ua()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterTypePqzAnonTier.INSTANCE.allocationSize(value.tier()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.version())
      );
  }

  @Override
  public void write(PqzAnonViewScope value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.seed(), buf);
      FfiConverterString.INSTANCE.write(value.ua(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterTypePqzAnonTier.INSTANCE.write(value.tier(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.version(), buf);
  }
}



