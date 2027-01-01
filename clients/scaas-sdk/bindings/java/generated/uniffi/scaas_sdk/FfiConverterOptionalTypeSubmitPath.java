package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeSubmitPath implements FfiConverterRustBuffer<SubmitPath> {
  INSTANCE;

  @Override
  public SubmitPath read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeSubmitPath.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(SubmitPath value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeSubmitPath.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(SubmitPath value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeSubmitPath.INSTANCE.write(value, buf);
    }
  }
}



