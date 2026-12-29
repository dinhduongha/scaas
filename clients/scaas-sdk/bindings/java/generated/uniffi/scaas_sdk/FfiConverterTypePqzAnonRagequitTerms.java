package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonRagequitTerms implements FfiConverterRustBuffer<PqzAnonRagequitTerms> {
  INSTANCE;

  @Override
  public PqzAnonRagequitTerms read(java.nio.ByteBuffer buf) {
    return new PqzAnonRagequitTerms(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonRagequitTerms value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.depositor()) +
            FfiConverterString.INSTANCE.allocationSize(value.value())
      );
  }

  @Override
  public void write(PqzAnonRagequitTerms value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.depositor(), buf);
      FfiConverterString.INSTANCE.write(value.value(), buf);
  }
}



