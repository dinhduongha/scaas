package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonRagequitTerms implements FfiConverterRustBuffer<ZetherAnonRagequitTerms> {
  INSTANCE;

  @Override
  public ZetherAnonRagequitTerms read(java.nio.ByteBuffer buf) {
    return new ZetherAnonRagequitTerms(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonRagequitTerms value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.depositor()) +
            FfiConverterString.INSTANCE.allocationSize(value.value())
      );
  }

  @Override
  public void write(ZetherAnonRagequitTerms value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.depositor(), buf);
      FfiConverterString.INSTANCE.write(value.value(), buf);
  }
}



