package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAuditReadRequest implements FfiConverterRustBuffer<PqzAuditReadRequest> {
  INSTANCE;

  @Override
  public PqzAuditReadRequest read(java.nio.ByteBuffer buf) {
    return new PqzAuditReadRequest(
      FfiConverterTypeKeyRef.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAuditReadRequest value) {
      return (
            FfiConverterTypeKeyRef.INSTANCE.allocationSize(value.auditor()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterString.INSTANCE.allocationSize(value.fromUa()) +
            FfiConverterLong.INSTANCE.allocationSize(value.sendCounter()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.acceptTokenKeyExposure())
      );
  }

  @Override
  public void write(PqzAuditReadRequest value, java.nio.ByteBuffer buf) {
      FfiConverterTypeKeyRef.INSTANCE.write(value.auditor(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterString.INSTANCE.write(value.fromUa(), buf);
      FfiConverterLong.INSTANCE.write(value.sendCounter(), buf);
      FfiConverterBoolean.INSTANCE.write(value.acceptTokenKeyExposure(), buf);
  }
}



