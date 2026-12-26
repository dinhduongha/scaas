package uniffi.scaas_sdk;


public enum FfiConverterTypeConfirmPayerLink implements FfiConverterRustBuffer<ConfirmPayerLink> {
  INSTANCE;

  @Override
  public ConfirmPayerLink read(java.nio.ByteBuffer buf) {
    return new ConfirmPayerLink(
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ConfirmPayerLink value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.payer())
      );
  }

  @Override
  public void write(ConfirmPayerLink value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.payer(), buf);
  }
}



