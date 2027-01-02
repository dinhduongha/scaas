package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypePqzSecondAuditorPayer implements FfiConverterRustBuffer<PqzSecondAuditorPayer> {
  INSTANCE;

  @Override
  public PqzSecondAuditorPayer read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypePqzSecondAuditorPayer.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(PqzSecondAuditorPayer value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypePqzSecondAuditorPayer.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(PqzSecondAuditorPayer value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypePqzSecondAuditorPayer.INSTANCE.write(value, buf);
    }
  }
}



