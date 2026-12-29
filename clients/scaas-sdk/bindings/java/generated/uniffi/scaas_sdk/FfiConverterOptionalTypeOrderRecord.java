package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeOrderRecord implements FfiConverterRustBuffer<OrderRecord> {
  INSTANCE;

  @Override
  public OrderRecord read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeOrderRecord.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(OrderRecord value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeOrderRecord.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(OrderRecord value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeOrderRecord.INSTANCE.write(value, buf);
    }
  }
}



