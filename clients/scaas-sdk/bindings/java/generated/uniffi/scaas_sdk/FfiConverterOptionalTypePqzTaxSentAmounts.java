package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypePqzTaxSentAmounts implements FfiConverterRustBuffer<PqzTaxSentAmounts> {
  INSTANCE;

  @Override
  public PqzTaxSentAmounts read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypePqzTaxSentAmounts.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(PqzTaxSentAmounts value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypePqzTaxSentAmounts.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(PqzTaxSentAmounts value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypePqzTaxSentAmounts.INSTANCE.write(value, buf);
    }
  }
}



