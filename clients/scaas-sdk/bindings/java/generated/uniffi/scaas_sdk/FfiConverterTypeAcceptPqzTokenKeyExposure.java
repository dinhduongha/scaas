package uniffi.scaas_sdk;


public enum FfiConverterTypeAcceptPqzTokenKeyExposure implements FfiConverterRustBuffer<AcceptPqzTokenKeyExposure> {
  INSTANCE;

  @Override
  public AcceptPqzTokenKeyExposure read(java.nio.ByteBuffer buf) {
    return new AcceptPqzTokenKeyExposure(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(AcceptPqzTokenKeyExposure value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.chainUid()) +
            FfiConverterString.INSTANCE.allocationSize(value.token())
      );
  }

  @Override
  public void write(AcceptPqzTokenKeyExposure value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.chainUid(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
  }
}



