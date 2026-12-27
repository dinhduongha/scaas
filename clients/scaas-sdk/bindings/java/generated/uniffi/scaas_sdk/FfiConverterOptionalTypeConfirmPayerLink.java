package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeConfirmPayerLink implements FfiConverterRustBuffer<ConfirmPayerLink> {
  INSTANCE;

  @Override
  public ConfirmPayerLink read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeConfirmPayerLink.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(ConfirmPayerLink value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeConfirmPayerLink.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(ConfirmPayerLink value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeConfirmPayerLink.INSTANCE.write(value, buf);
    }
  }
}



