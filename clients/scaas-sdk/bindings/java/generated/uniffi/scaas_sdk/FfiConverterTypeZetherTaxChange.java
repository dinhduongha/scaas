package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherTaxChange implements FfiConverterRustBuffer<ZetherTaxChange> {
  INSTANCE;

  @Override
  public ZetherTaxChange read(java.nio.ByteBuffer buf) {
    return new ZetherTaxChange(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherTaxChange value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.item()) +
            FfiConverterString.INSTANCE.allocationSize(value.was()) +
            FfiConverterString.INSTANCE.allocationSize(value.now())
      );
  }

  @Override
  public void write(ZetherTaxChange value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.item(), buf);
      FfiConverterString.INSTANCE.write(value.was(), buf);
      FfiConverterString.INSTANCE.write(value.now(), buf);
  }
}



