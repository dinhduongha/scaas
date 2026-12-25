package uniffi.scaas_sdk;


public enum FfiConverterTypeAuditorListConsent implements FfiConverterRustBuffer<AuditorListConsent> {
  INSTANCE;

  @Override
  public AuditorListConsent read(java.nio.ByteBuffer buf) {
    return new AuditorListConsent(
      FfiConverterTypeKeyRef.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(AuditorListConsent value) {
      return (
            FfiConverterTypeKeyRef.INSTANCE.allocationSize(value.signer()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token())
      );
  }

  @Override
  public void write(AuditorListConsent value, java.nio.ByteBuffer buf) {
      FfiConverterTypeKeyRef.INSTANCE.write(value.signer(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
  }
}



