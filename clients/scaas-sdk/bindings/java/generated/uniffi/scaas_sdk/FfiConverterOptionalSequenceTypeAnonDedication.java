package uniffi.scaas_sdk;

public enum FfiConverterOptionalSequenceTypeAnonDedication implements FfiConverterRustBuffer<java.util.List<AnonDedication>> {
  INSTANCE;

  @Override
  public java.util.List<AnonDedication> read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterSequenceTypeAnonDedication.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(java.util.List<AnonDedication> value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterSequenceTypeAnonDedication.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(java.util.List<AnonDedication> value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterSequenceTypeAnonDedication.INSTANCE.write(value, buf);
    }
  }
}



