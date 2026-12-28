package uniffi.scaas_sdk;


public enum FfiConverterTypePqzShieldPayer implements FfiConverterRustBuffer<PqzShieldPayer> {
  INSTANCE;

  @Override
  public PqzShieldPayer read(java.nio.ByteBuffer buf) {
    return new PqzShieldPayer(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzShieldPayer value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.payer()) +
            FfiConverterString.INSTANCE.allocationSize(value.amount())
      );
  }

  @Override
  public void write(PqzShieldPayer value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.payer(), buf);
      FfiConverterString.INSTANCE.write(value.amount(), buf);
  }
}



