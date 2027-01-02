package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypePqzSecondAuditor implements FfiConverterRustBuffer<PqzSecondAuditor> {
  INSTANCE;

  @Override
  public PqzSecondAuditor read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypePqzSecondAuditor.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(PqzSecondAuditor value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypePqzSecondAuditor.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(PqzSecondAuditor value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypePqzSecondAuditor.INSTANCE.write(value, buf);
    }
  }
}



