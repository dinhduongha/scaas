package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeAcceptPqzTokenKeyExposure implements FfiConverterRustBuffer<AcceptPqzTokenKeyExposure> {
  INSTANCE;

  @Override
  public AcceptPqzTokenKeyExposure read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeAcceptPqzTokenKeyExposure.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(AcceptPqzTokenKeyExposure value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeAcceptPqzTokenKeyExposure.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(AcceptPqzTokenKeyExposure value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeAcceptPqzTokenKeyExposure.INSTANCE.write(value, buf);
    }
  }
}



