package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypePqzSecondAuditorOf implements FfiConverterRustBuffer<PqzSecondAuditorOf> {
  INSTANCE;

  @Override
  public PqzSecondAuditorOf read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypePqzSecondAuditorOf.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(PqzSecondAuditorOf value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypePqzSecondAuditorOf.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(PqzSecondAuditorOf value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypePqzSecondAuditorOf.INSTANCE.write(value, buf);
    }
  }
}



