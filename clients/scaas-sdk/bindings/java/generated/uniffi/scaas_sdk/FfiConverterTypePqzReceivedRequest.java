package uniffi.scaas_sdk;


public enum FfiConverterTypePqzReceivedRequest implements FfiConverterRustBuffer<PqzReceivedRequest> {
  INSTANCE;

  @Override
  public PqzReceivedRequest read(java.nio.ByteBuffer buf) {
    return new PqzReceivedRequest(
      FfiConverterTypeKeyRef.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterOptionalTypeAcceptPqzTokenKeyExposure.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzReceivedRequest value) {
      return (
            FfiConverterTypeKeyRef.INSTANCE.allocationSize(value.signer()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterLong.INSTANCE.allocationSize(value.keyVersion()) +
            FfiConverterLong.INSTANCE.allocationSize(value.handled()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.payers()) +
            FfiConverterOptionalTypeAcceptPqzTokenKeyExposure.INSTANCE.allocationSize(value.acceptTokenKeyExposure())
      );
  }

  @Override
  public void write(PqzReceivedRequest value, java.nio.ByteBuffer buf) {
      FfiConverterTypeKeyRef.INSTANCE.write(value.signer(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterLong.INSTANCE.write(value.keyVersion(), buf);
      FfiConverterLong.INSTANCE.write(value.handled(), buf);
      FfiConverterInteger.INSTANCE.write(value.payers(), buf);
      FfiConverterOptionalTypeAcceptPqzTokenKeyExposure.INSTANCE.write(value.acceptTokenKeyExposure(), buf);
  }
}



