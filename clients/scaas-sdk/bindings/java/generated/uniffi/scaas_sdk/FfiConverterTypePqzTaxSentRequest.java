package uniffi.scaas_sdk;


public enum FfiConverterTypePqzTaxSentRequest implements FfiConverterRustBuffer<PqzTaxSentRequest> {
  INSTANCE;

  @Override
  public PqzTaxSentRequest read(java.nio.ByteBuffer buf) {
    return new PqzTaxSentRequest(
      FfiConverterTypeKeyRef.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzTaxSentRequest value) {
      return (
            FfiConverterTypeKeyRef.INSTANCE.allocationSize(value.signer()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterLong.INSTANCE.allocationSize(value.from())
      );
  }

  @Override
  public void write(PqzTaxSentRequest value, java.nio.ByteBuffer buf) {
      FfiConverterTypeKeyRef.INSTANCE.write(value.signer(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterLong.INSTANCE.write(value.from(), buf);
  }
}



