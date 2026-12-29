package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherHiddenFee implements FfiConverterRustBuffer<ZetherHiddenFee> {
  INSTANCE;

  @Override
  public ZetherHiddenFee read(java.nio.ByteBuffer buf) {
    return new ZetherHiddenFee(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherHiddenFee value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.payee()) +
            FfiConverterString.INSTANCE.allocationSize(value.amount())
      );
  }

  @Override
  public void write(ZetherHiddenFee value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.payee(), buf);
      FfiConverterString.INSTANCE.write(value.amount(), buf);
  }
}



