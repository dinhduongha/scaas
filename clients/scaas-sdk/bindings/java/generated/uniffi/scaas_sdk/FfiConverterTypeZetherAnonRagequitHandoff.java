package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonRagequitHandoff implements FfiConverterRustBuffer<ZetherAnonRagequitHandoff> {
  INSTANCE;

  @Override
  public ZetherAnonRagequitHandoff read(java.nio.ByteBuffer buf) {
    return new ZetherAnonRagequitHandoff(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonRagequitHandoff value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.label()) +
            FfiConverterLong.INSTANCE.allocationSize(value.leafIndex()) +
            FfiConverterLong.INSTANCE.allocationSize(value.amount()) +
            FfiConverterString.INSTANCE.allocationSize(value.nullifier()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validUntilBlock()) +
            FfiConverterString.INSTANCE.allocationSize(value.proof())
      );
  }

  @Override
  public void write(ZetherAnonRagequitHandoff value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.label(), buf);
      FfiConverterLong.INSTANCE.write(value.leafIndex(), buf);
      FfiConverterLong.INSTANCE.write(value.amount(), buf);
      FfiConverterString.INSTANCE.write(value.nullifier(), buf);
      FfiConverterLong.INSTANCE.write(value.validUntilBlock(), buf);
      FfiConverterString.INSTANCE.write(value.proof(), buf);
  }
}



