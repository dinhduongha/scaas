package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonAuditRequest implements FfiConverterRustBuffer<PqzAnonAuditRequest> {
  INSTANCE;

  @Override
  public PqzAnonAuditRequest read(java.nio.ByteBuffer buf) {
    return new PqzAnonAuditRequest(
      FfiConverterTypeKeyRef.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonAuditRequest value) {
      return (
            FfiConverterTypeKeyRef.INSTANCE.allocationSize(value.signer()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterLong.INSTANCE.allocationSize(value.fromBlock()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.acceptTokenKeyExposure())
      );
  }

  @Override
  public void write(PqzAnonAuditRequest value, java.nio.ByteBuffer buf) {
      FfiConverterTypeKeyRef.INSTANCE.write(value.signer(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterLong.INSTANCE.write(value.fromBlock(), buf);
      FfiConverterBoolean.INSTANCE.write(value.acceptTokenKeyExposure(), buf);
  }
}



