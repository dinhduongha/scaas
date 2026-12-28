package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypePqzReceivedTax implements FfiConverterRustBuffer<PqzReceivedTax> {
  INSTANCE;

  @Override
  public PqzReceivedTax read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypePqzReceivedTax.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(PqzReceivedTax value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypePqzReceivedTax.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(PqzReceivedTax value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypePqzReceivedTax.INSTANCE.write(value, buf);
    }
  }
}



