package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonVersions implements FfiConverterRustBuffer<PqzAnonVersions> {
  INSTANCE;

  @Override
  public PqzAnonVersions read(java.nio.ByteBuffer buf) {
    return new PqzAnonVersions(
      FfiConverterSequenceTypePqzAnonVersion.INSTANCE.read(buf),
      FfiConverterTypeAnonPaymentNotice.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonVersions value) {
      return (
            FfiConverterSequenceTypePqzAnonVersion.INSTANCE.allocationSize(value.versions()) +
            FfiConverterTypeAnonPaymentNotice.INSTANCE.allocationSize(value.notice())
      );
  }

  @Override
  public void write(PqzAnonVersions value, java.nio.ByteBuffer buf) {
      FfiConverterSequenceTypePqzAnonVersion.INSTANCE.write(value.versions(), buf);
      FfiConverterTypeAnonPaymentNotice.INSTANCE.write(value.notice(), buf);
  }
}



