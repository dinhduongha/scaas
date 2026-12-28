package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonVersions implements FfiConverterRustBuffer<ZetherAnonVersions> {
  INSTANCE;

  @Override
  public ZetherAnonVersions read(java.nio.ByteBuffer buf) {
    return new ZetherAnonVersions(
      FfiConverterSequenceTypeZetherAnonVersion.INSTANCE.read(buf),
      FfiConverterTypeAnonPaymentNotice.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonVersions value) {
      return (
            FfiConverterSequenceTypeZetherAnonVersion.INSTANCE.allocationSize(value.versions()) +
            FfiConverterTypeAnonPaymentNotice.INSTANCE.allocationSize(value.notice()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.taxedEnvelopes())
      );
  }

  @Override
  public void write(ZetherAnonVersions value, java.nio.ByteBuffer buf) {
      FfiConverterSequenceTypeZetherAnonVersion.INSTANCE.write(value.versions(), buf);
      FfiConverterTypeAnonPaymentNotice.INSTANCE.write(value.notice(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.taxedEnvelopes(), buf);
  }
}



